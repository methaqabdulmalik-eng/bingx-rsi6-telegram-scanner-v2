"""Bounded manual receiver recovery; one worker, independent heartbeat monitor.

A stalled or unclassified worker is never replaced while it may still publish.
The owner must treat a failed supervisor as an unsuccessful scanner session.
"""
from dataclasses import dataclass
import logging
import threading
import time


@dataclass(frozen=True)
class ReceiverOutcome:
    kind: str  # stopped, retry, fatal
    reason: str = ''
    retry_after: int = 0


class ReceiverFailure(RuntimeError):
    pass


class ReceiverSupervisor(threading.Thread):
    def __init__(self, receiver, stop_event, on_failure, metric, *,
                 stall_seconds=120, tick_seconds=1, retry_delays=(5, 10, 20, 40),
                 max_retry_after=300, clock=time.monotonic):
        super().__init__(name='TelegramReceiverSupervisor', daemon=True)
        self.receiver = receiver
        self.stop_event = stop_event
        self.on_failure = on_failure
        self.metric = metric
        self.stall_seconds = stall_seconds
        self.tick_seconds = tick_seconds
        self.retry_delays = retry_delays
        self.max_retry_after = max_retry_after
        self.clock = clock
        self.failure = None
        self._lock = threading.Lock()
        self._last_progress = None
        self._healthy = False

    def heartbeat(self):
        with self._lock:
            self._last_progress = self.clock()

    def healthy(self):
        with self._lock:
            self._last_progress = self.clock()
            self._healthy = True

    def _fail(self, reason):
        if self.failure is None:
            self.failure = reason
            self.metric('receiver_fatal')
            logging.error('Manual receiver supervision failed: %s', reason)
            self.stop_event.set()
            self.on_failure()

    def run(self):
        worker = None
        streak = 0
        try:
            while not self.stop_event.is_set():
                result = []
                with self._lock:
                    self._healthy = False
                    self._last_progress = self.clock()

                def work():
                    try:
                        result.append(self.receiver(self.heartbeat, self.healthy))
                    except BaseException:
                        # An unknown failure could have interrupted a durable send.
                        result.append(ReceiverOutcome('fatal', 'unclassified_worker_failure'))

                worker = threading.Thread(target=work, name='TelegramPrivateReceiver', daemon=True)
                worker.start()
                self.metric('receiver_worker_started')
                while worker.is_alive():
                    worker.join(self.tick_seconds)
                    with self._lock:
                        elapsed = self.clock() - self._last_progress
                    if worker.is_alive() and not self.stop_event.is_set() and elapsed >= self.stall_seconds:
                        self.metric('receiver_watchdog_timeout')
                        self._fail('worker_stalled')
                        # Do not spawn another worker. Remain alive until the old one
                        # exits; the scanner's bounded join rejects a dirty handoff.
                worker.join()
                worker = None
                if self.failure is not None:
                    return
                outcome = result[0] if len(result) == 1 else None
                if isinstance(outcome, ReceiverOutcome) and outcome.kind == 'fatal':
                    self.metric('receiver_unexpected_exit')
                    self._fail(outcome.reason or 'fatal_worker_exit')
                    return
                if self.stop_event.is_set():
                    return
                self.metric('receiver_unexpected_exit')
                if not isinstance(outcome, ReceiverOutcome) or outcome.kind != 'retry':
                    self._fail('unexpected_worker_exit')
                    return
                with self._lock:
                    if self._healthy:
                        streak = 0
                self.metric('receiver_transient_failure')
                if streak >= len(self.retry_delays):
                    self._fail('retry_budget_exhausted')
                    return
                # Never shorten an explicit server cooldown. Excessive delays
                # require operator recovery rather than an early retry.
                delay = max(self.retry_delays[streak], outcome.retry_after)
                if delay > self.max_retry_after:
                    self._fail('retry_after_exceeds_budget')
                    return
                streak += 1
                logging.warning('Manual receiver recovery scheduled in %s seconds', delay)
                self.metric('receiver_retry_scheduled')
                if self.stop_event.wait(delay):
                    return
                self.metric('receiver_restart')
        except BaseException:
            self._fail('supervisor_internal_failure')
        finally:
            if worker is not None and worker.is_alive():
                # A monitor failure must not leave an overlapping live worker.
                self._fail('worker_still_running')
                worker.join()
