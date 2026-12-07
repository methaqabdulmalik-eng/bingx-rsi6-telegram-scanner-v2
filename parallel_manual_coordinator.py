"""Bounded one-way overlap: one original manual copy and one alert pass.

Start manual only when alert idle, permit alert after manual exposure.
All state transitions use shared exact pin; no lock across scripted I/O.
Reopen with unresolved manual operations requires signed review first.
"""
from delta_ledger import LedgerError
from dynamic_fifo_coordinator import DynamicFifoCoordinator,CoordinatedDispatch
from parallel_manual_ledger import ParallelManualLedger
from attempt_dispatch_fixture import _CooldownStop,_EditDeferred
from dispatch_control import BotCooldownDeferred

class ParallelCoordinator(DynamicFifoCoordinator):
    def __init__(self,ledger,pin,token,*,reviewed=False,synthetic_only=False):
        if type(ledger) is not ParallelManualLedger:
            raise LedgerError('exact parallel fixture required')
        super().__init__(ledger,pin,token,reviewed=reviewed,synthetic_only=synthetic_only)
        if ledger.copy_view(pin)['active'] or ledger.confirmation_view(pin)['active']:
            raise LedgerError('unresolved manual operation requires explicit review before reopen')
        self.manual_running=False
        self.manual_exposed=False

    def _alert_allowed(self):
        self._guard()
        if self.manual_running and not self.manual_exposed:
            raise LedgerError('manual intent not exposed')

    def _begin_manual(self):
        self._guard()
        if self.active or self.manual_running:
            raise LedgerError('dispatch already active')
        self.manual_running=True
        self.manual_exposed=False

    def _end_manual(self):
        self.manual_running=False
        self.manual_exposed=False

    def ingest_manual(self,*args,**kw):
        with self.lock:
            if self.manual_running:
                raise LedgerError('manual receiver deferred during copy')
            return super().ingest_manual(*args,**kw)

    def advance(self):
        with self.lock:
            self._alert_allowed()
            return super().advance()

    def dispatch(self,signer,transport):
        with self.lock:
            self._alert_allowed()
            if self.active: raise LedgerError('alert already active')
            h=self.ledger.fifo_view(self._pin)['bound_head']
            if not h: raise LedgerError('no active head')
            return ParallelAlertDispatch(self,signer,h['record'],transport)

class ParallelAlertDispatch(CoordinatedDispatch):
    def run(self):
        # Atomically reserve the alert lane. Call the underlying sender's run
        # (the middle class owns the same flag for serial scopes).
        from attempt_dispatch_fixture import SyntheticAttemptDispatch
        c=self.coordinator
        with c.lock:
            c._alert_allowed()
            if c.active: raise LedgerError('alert already active')
            c.active=True
        try:
            return SyntheticAttemptDispatch.run(self)
        except BaseException:
            with c.lock: c.stopped=True
            raise
        finally:
            with c.lock: c.active=False

    def _event(self,kind,dest,**extra):
        with self.coordinator.lock:
            if kind in ('intent','expose') and not self._bot_ready():
                if kind=='intent':
                    raise _CooldownStop('shared cooldown before intent')
                # The legacy callback observes pending and durably cancels
                # this unexposed intent. No scripted transport was called.
                raise BotCooldownDeferred(1)
            return super()._event(kind,dest,**extra)

    def _edit_event(self,phase,dest,**extra):
        with self.coordinator.lock:
            if phase=='expose' and not self._bot_ready():
                super()._edit_event('deferred',dest)
                raise _EditDeferred('shared cooldown before edit exposure')
            return super()._edit_event(phase,dest,**extra)
