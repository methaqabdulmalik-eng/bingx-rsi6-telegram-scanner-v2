"""R00.4.1-D: deterministic read faults, supervision and durable delivery tests."""
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

import requests
from receiver_supervisor import ReceiverFailure, ReceiverOutcome, ReceiverSupervisor
from state_store import SessionCheckpoint, backup_path
from session_state import initialize
from manual_publisher import ManualPublisher
from monitoring import SessionMetrics, private_summary
from test_baseline import s
from test_manual_publisher import update


class RecordingEvent(threading.Event):
    """Record requested recovery waits without real sleeping."""
    def __init__(self):
        super().__init__()
        self.delays = []

    def wait(self, timeout=None):
        self.delays.append(timeout)
        return self.is_set()


class SupervisorTests(unittest.TestCase):
    def setUp(self):
        self.stop = RecordingEvent()
        self.counts = Counter()
        self.failed = Mock()

    def create(self, receiver, **kw):
        return ReceiverSupervisor(receiver, self.stop, self.failed,
                                  lambda name: self.counts.update([name]), **kw)

    def run_supervisor(self, receiver, **kw):
        sup = self.create(receiver, **kw)
        sup.start(); sup.join(3)
        self.assertFalse(sup.is_alive())
        return sup

    def test_bounded_restarts_then_fatal(self):
        receiver = Mock(return_value=ReceiverOutcome('retry','transport'))
        sup = self.run_supervisor(receiver)
        self.assertEqual(receiver.call_count, 5)
        self.assertEqual(self.stop.delays, [5, 10, 20, 40])
        self.assertEqual(self.counts['receiver_restart'], 4)
        self.assertEqual(sup.failure, 'retry_budget_exhausted')
        self.failed.assert_called_once()

    def test_retry_after_not_shortened(self):
        def recovered(beat, healthy):
            self.stop.set()
            return ReceiverOutcome('stopped')
        receiver = Mock(side_effect=[ReceiverOutcome('retry','rate',90), recovered])
        # Mock side effects return callables verbatim; explicit wrapper runs them.
        def run(beat, healthy):
            out = receiver(beat, healthy)
            return out(beat,healthy) if callable(out) else out
        sup = self.run_supervisor(run)
        self.assertEqual(self.stop.delays, [90])
        self.assertIsNone(sup.failure)
        self.failed.assert_not_called()

    def test_retry_after_above_budget_stops_no_early_retry(self):
        receiver = Mock(return_value=ReceiverOutcome('retry','rate',301))
        sup = self.run_supervisor(receiver)
        self.assertEqual(sup.failure,'retry_after_exceeds_budget')
        self.assertEqual(self.stop.delays,[])
        receiver.assert_called_once()

    def test_healthy_iteration_resets_streak(self):
        n = 0
        def run(beat, healthy):
            nonlocal n
            n += 1
            if n == 2: healthy()
            if n == 4:
                self.stop.set(); return ReceiverOutcome('stopped')
            return ReceiverOutcome('retry','temporary')
        sup=self.run_supervisor(run)
        self.assertIsNone(sup.failure)
        self.assertEqual(self.stop.delays,[5,5,10])

    def test_fatal_even_if_stop_already_requested_by_worker(self):
        def run(beat, healthy):
            self.stop.set(); return ReceiverOutcome('fatal','checkpoint')
        sup=self.run_supervisor(run)
        self.assertEqual(sup.failure,'checkpoint'); self.failed.assert_called_once()
        self.assertEqual(self.counts['receiver_restart'],0)

    def test_unclassified_exception_no_retry(self):
        sup=self.run_supervisor(Mock(side_effect=RuntimeError('synthetic')))
        self.assertEqual(sup.failure,'unclassified_worker_failure')
        self.assertEqual(self.counts['receiver_worker_started'],1)

    def test_unexpected_clean_exit_without_stop_is_failure(self):
        sup=self.run_supervisor(Mock(return_value=ReceiverOutcome('stopped')))
        self.assertEqual(sup.failure,'unexpected_worker_exit')

    def test_normal_stop_does_not_start_worker(self):
        self.stop.set(); receiver=Mock()
        sup=self.run_supervisor(receiver)
        self.assertIsNone(sup.failure); receiver.assert_not_called()

    def test_stop_during_backoff_cancels_restart(self):
        stop=self.stop
        def metric(name):
            self.counts.update([name])
            if name=='receiver_retry_scheduled': stop.set()
        receiver=Mock(return_value=ReceiverOutcome('retry','temporary'))
        sup=ReceiverSupervisor(receiver,stop,self.failed,metric)
        sup.start(); sup.join(3)
        self.assertFalse(sup.is_alive()); self.assertIsNone(sup.failure)
        receiver.assert_called_once(); self.assertEqual(self.counts['receiver_restart'],0)

    def test_watchdog_never_overlaps_stalled_worker(self):
        entered=threading.Event(); release=threading.Event(); failed=threading.Event()
        def run(beat,healthy):
            entered.set(); release.wait(3); return ReceiverOutcome('stopped')
        receiver=Mock(side_effect=run)
        sup=ReceiverSupervisor(receiver,threading.Event(),failed.set,
                               lambda k:self.counts.update([k]),stall_seconds=.05,tick_seconds=.005)
        sup.start()
        try:
            self.assertTrue(entered.wait(1)); self.assertTrue(failed.wait(1))
            self.assertTrue(sup.is_alive()); self.assertTrue(sup.stop_event.is_set())
            self.assertEqual(sup.failure,'worker_stalled'); receiver.assert_called_once()
        finally:
            release.set(); sup.join(3)
        self.assertFalse(sup.is_alive()); self.assertEqual(self.counts['receiver_restart'],0)
        self.assertEqual(self.counts['receiver_watchdog_timeout'],1)

    def test_progress_prevents_watchdog_false_positive(self):
        # Inject a stationary monotonic clock: a long wait is not itself a stall.
        stop=threading.Event(); entered=threading.Event(); release=threading.Event()
        def run(beat,healthy):
            beat(); entered.set(); release.wait(2); stop.set(); return ReceiverOutcome('stopped')
        sup=ReceiverSupervisor(run,stop,self.failed,lambda k:self.counts.update([k]),
                               stall_seconds=.01,tick_seconds=.005,clock=lambda:10)
        sup.start()
        try:
            self.assertTrue(entered.wait(1)); time.sleep(.03)
            self.assertIsNone(sup.failure)
        finally:
            release.set(); sup.join(3)
        self.assertFalse(sup.is_alive()); self.failed.assert_not_called()


class ReceiverIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.stack=ExitStack(); self.addCleanup(self.stack.close)
        self.root=Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.alert=self.root/'alert_state.json'; self.manual=self.root/'manual_state.json'
        self.stop=RecordingEvent(); self.metrics=SessionMetrics()
        for key,val in {'STATE_FILE':self.alert,'MANUAL_STATE_FILE':self.manual,
                        'TELEGRAM_BOT_TOKEN':'123456789:'+'A'*35,'TELEGRAM_CHAT_ID':'123',
                        'TELEGRAM_CHANNEL_ID':'-100456','TELEGRAM_ALLOWED_USER_ID':123,
                        '_telegram_stop_event':self.stop,'_session_stop_event':threading.Event(),
                        '_session_deadline':None,'_telegram_update_offset':None,
                        '_alert_checkpoint':None,'_session_publisher':None,
                        '_active_receiver':None,'_metrics':self.metrics}.items():
            self.stack.enter_context(patch.object(s,key,val))
        self.stack.enter_context(patch('requests.sessions.Session.request',side_effect=AssertionError('no network')))
        initialize(self.root,123,'-100456')
        self.api=self.stack.enter_context(patch.object(s,'telegram_api_request'))
        self.publisher=ManualPublisher(self.manual,123,'-100456',self.api,s.TelegramRejected,
                                       checkpoint=SessionCheckpoint(self.manual),metrics=self.metrics,
                                       stop_requested=self.stop.is_set)

    def counts(self): return self.metrics.snapshot({},0)['counts']

    def receiver(self): return s.telegram_receiver(publisher=self.publisher)

    def supervise(self):
        sup=ReceiverSupervisor(lambda beat,healthy:s.telegram_receiver(publisher=self.publisher,heartbeat=beat,healthy=healthy),
                               self.stop,s.request_session_stop,self.metrics.add)
        sup.start(); sup.join(3); self.assertFalse(sup.is_alive()); return sup

    def test_poll_read_429_preserves_server_delay(self):
        self.publisher.ingest([update()])
        self.api.side_effect=[{'url':''},s.TelegramReadError(429,17)]
        self.assertEqual(self.receiver(),ReceiverOutcome('retry','read_rate_limit',17))
        self.assertEqual([c.args[0] for c in self.api.call_args_list],['getWebhookInfo','getUpdates'])
        self.assertEqual(self.publisher.records['9']['status'],'pending')

    def test_transport_failure_can_process_saved_pending_work(self):
        self.publisher.ingest([update()])
        self.api.side_effect=[{'url':''},requests.ConnectionError('fixture'),{'message_id':12},{'message_id':13}]
        self.assertEqual(self.receiver().kind,'retry')
        self.assertEqual(self.publisher.records['9']['status'],'acknowledged')
        self.assertEqual([c.args[0] for c in self.api.call_args_list],['getWebhookInfo','getUpdates','copyMessage','sendMessage'])

    def test_critical_conflict_does_not_process_pending(self):
        self.publisher.ingest([update()]); self.api.side_effect=[{'url':''},s.TelegramReadError(409)]
        sup=self.supervise(); self.assertEqual(sup.failure,'read_conflict')
        self.assertTrue(s._session_stop_event.is_set())
        self.assertEqual(self.publisher.records['9']['status'],'pending')
        self.assertEqual(self.api.call_count,2)

    def test_active_webhook_is_fatal_no_mutation(self):
        self.api.return_value={'url':'https://example.invalid/fixture'}
        sup=self.supervise(); self.assertEqual(sup.failure,'active_webhook')
        self.api.assert_called_once_with('getWebhookInfo')
        self.assertTrue(s._session_stop_event.is_set())

    def test_malformed_webhook_response_fail_closed(self):
        self.api.return_value={}; self.assertEqual(self.receiver().kind,'fatal')
        self.api.assert_called_once_with('getWebhookInfo')

    def test_invalid_update_payload_fatal(self):
        self.api.side_effect=[{'url':''},{}]
        self.assertEqual(self.receiver().kind,'fatal'); self.assertIsNone(s._telegram_update_offset)

    def test_invalid_update_id_never_advances_offset(self):
        self.api.side_effect=[{'url':''},[{'update_id':False}]]
        self.assertEqual(self.receiver().kind,'fatal'); self.assertIsNone(s._telegram_update_offset)

    def test_missing_checkpoint_before_webhook_no_io(self):
        backup_path(self.manual).unlink()
        self.assertEqual(self.receiver().kind,'fatal'); self.api.assert_not_called()
        self.assertTrue(s._session_stop_event.is_set())

    def test_missing_checkpoint_after_webhook_no_offset_ack(self):
        self.publisher.ingest([update()]); s._telegram_update_offset=2
        def api(*args,**kw):
            backup_path(self.manual).unlink(); return {'url':''}
        self.api.side_effect=api
        self.assertEqual(self.receiver().kind,'fatal'); self.api.assert_called_once_with('getWebhookInfo')

    def test_successful_restart_preserves_offset_and_dedup(self):
        polls=[]
        def api(method,payload=None,**kw):
            if method=='getWebhookInfo': return {'url':''}
            if method=='getUpdates':
                polls.append(dict(payload))
                if len(polls)==1: return [update(uid=50)]
                if len(polls)==2: raise s.TelegramReadError(502)
                if len(polls)==3: return [update(uid=51)]  # replay same source ID
                self.stop.set(); return []
            return {'message_id':100}
        self.api.side_effect=api
        sup=self.supervise(); self.assertIsNone(sup.failure)
        self.assertEqual([p.get('offset') for p in polls],[None,51,51,52])
        self.assertEqual([c.args[0] for c in self.api.call_args_list].count('copyMessage'),1)
        self.assertEqual(self.counts()['receiver_restart'],1)
        self.assertEqual(self.publisher.records['9']['status'],'acknowledged')

    def test_ambiguous_copy_not_retried_after_read_recovery(self):
        polls=0
        def api(method,payload=None,**kw):
            nonlocal polls
            if method=='getWebhookInfo': return {'url':''}
            if method=='getUpdates':
                polls+=1
                if polls==1: return [update(uid=50)]
                if polls==2: raise s.TelegramReadError(503)
                if polls==3: return [update(uid=51)]
                self.stop.set(); return []
            if method=='copyMessage': raise requests.ReadTimeout('fixture')
            return {'message_id':100}
        self.api.side_effect=api
        sup=self.supervise(); self.assertIsNone(sup.failure)
        self.assertEqual(self.publisher.records['9']['status'],'uncertain')
        self.assertEqual([c.args[0] for c in self.api.call_args_list].count('copyMessage'),1)

    def test_stop_after_intent_before_copy_restores_pending(self):
        self.publisher.ingest([update()]); orig=self.publisher.commit
        def commit(state):
            orig(state)
            if state['manual']['records']['9']['status']=='in_flight': self.stop.set()
        with patch.object(self.publisher,'commit',side_effect=commit):
            self.assertFalse(self.publisher.run_one())
        self.api.assert_not_called()
        self.assertEqual(SessionCheckpoint(self.manual).load()['manual']['records']['9']['status'],'pending')
        self.assertEqual(self.publisher.records['9']['attempts'],0)

    def test_stop_during_copy_saves_ack_without_confirmation(self):
        self.publisher.ingest([update()])
        def api(method,payload): self.stop.set(); return {'message_id':100}
        self.api.side_effect=api; self.assertTrue(self.publisher.run_one())
        self.assertEqual(self.publisher.records['9']['status'],'acknowledged')
        self.api.assert_called_once(); self.assertEqual(self.api.call_args.args[0],'copyMessage')

    def test_copy_checkpoint_failure_never_restarts(self):
        def api(method,payload=None,**kw):
            if method=='getWebhookInfo': return {'url':''}
            if method=='getUpdates': return [update()]
            if method=='copyMessage': backup_path(self.manual).unlink(); return {'message_id':100}
            self.fail('unexpected method')
        self.api.side_effect=api
        sup=self.supervise(); self.assertEqual(sup.failure,'manual_processing_failed')
        self.assertTrue(self.publisher.checkpoint.failed)
        self.assertEqual([c.args[0] for c in self.api.call_args_list].count('copyMessage'),1)
        self.assertEqual(self.counts().get('receiver_restart',0),0)

    def test_duplicate_receiver_start_rejected(self):
        entered=threading.Event(); release=threading.Event()
        counted=threading.Event()
        s._session_publisher=self.publisher
        original_add=self.metrics.add
        def metric(name,*args,**kw):
            result=original_add(name,*args,**kw)
            if name=='receiver_worker_started':
                counted.set()
            return result
        def api(method,payload=None,**kw):
            if method=='getWebhookInfo': return {'url':''}
            entered.set(); release.wait(5); return []
        self.api.side_effect=api
        with patch.object(self.metrics,'add',side_effect=metric):
            sup=s.start_telegram_receiver()
            try:
                self.assertTrue(entered.wait(3))
                with self.assertRaises(ReceiverFailure): s.start_telegram_receiver()
                # Worker entry can precede the supervisor's metric update.
                # Wait for the actual update, not an arbitrary sleep.
                self.assertTrue(counted.wait(3))
                self.assertEqual(self.counts()['receiver_worker_started'],1)
            finally:
                self.stop.set(); release.set(); sup.join(5)
        self.assertFalse(sup.is_alive())
        self.assertEqual(self.counts()['receiver_worker_started'],1)
        self.assertEqual([c.args[0] for c in self.api.call_args_list],
                         ['getWebhookInfo','getUpdates'])

    def test_main_propagates_fatal_refuses_clean_handoff(self):
        self.api.return_value={'url':'https://example.invalid/fixture'}
        def cycle(*args,**kwargs):
            self.assertTrue(s._session_stop_event.wait(2))
            return Mock(next_priority=(),stop_reason=None,results={'fixture':1})
        with patch.object(s,'scan_cycle',side_effect=cycle),patch.object(s,'publish_session_report') as report:
            with self.assertRaises(ReceiverFailure): s.main()
            report.assert_not_called()
        self.assertTrue(s._session_stop_event.is_set())
        self.api.assert_called_once_with('getWebhookInfo')
        self.assertIsNotNone(SessionCheckpoint(self.alert).load())
        self.assertIsNotNone(SessionCheckpoint(self.manual).load())

    def test_rate_limit_recovery_retains_pending_until_wait(self):
        self.publisher.ingest([update()]); polls=0
        def api(method,payload=None,**kw):
            nonlocal polls
            if method=='getWebhookInfo': return {'url':''}
            if method=='getUpdates':
                polls+=1
                if polls==1: raise s.TelegramReadError(429,29)
                if polls==2: return []
                self.stop.set(); return []
            if method=='copyMessage':
                self.assertEqual(self.stop.delays,[29])
                return {'message_id':100}
            return {'message_id':101}
        self.api.side_effect=api
        sup=self.supervise(); self.assertIsNone(sup.failure)
        self.assertEqual(self.publisher.records['9']['status'],'acknowledged')
        self.assertEqual([c.args[0] for c in self.api.call_args_list].count('copyMessage'),1)

    def test_watchdog_during_copy_waits_and_preserves_late_receipt(self):
        entered=threading.Event(); release=threading.Event(); failed=threading.Event()
        def api(method,payload=None,**kw):
            if method=='getWebhookInfo': return {'url':''}
            if method=='getUpdates': return [update()]
            if method=='copyMessage':
                entered.set(); release.wait(3); return {'message_id':100}
            self.fail('no confirmation after stop')
        self.api.side_effect=api
        def failure():
            s.request_session_stop(); failed.set()
        sup=ReceiverSupervisor(lambda beat,healthy:s.telegram_receiver(publisher=self.publisher,heartbeat=beat,healthy=healthy),
                               self.stop,failure,self.metrics.add,stall_seconds=.1,tick_seconds=.005)
        sup.start()
        try:
            self.assertTrue(entered.wait(1)); self.assertTrue(failed.wait(1))
            self.assertTrue(sup.is_alive()); self.assertEqual(sup.failure,'worker_stalled')
        finally:
            release.set(); sup.join(3)
        self.assertFalse(sup.is_alive()); self.assertEqual(self.counts().get('receiver_restart',0),0)
        self.assertEqual(self.publisher.records['9']['status'],'acknowledged')
        self.assertEqual([c.args[0] for c in self.api.call_args_list],['getWebhookInfo','getUpdates','copyMessage'])

    def test_stop_during_webhook_never_polls(self):
        def api(*args,**kw):
            self.stop.set(); return {'url':''}
        self.api.side_effect=api
        self.assertEqual(self.receiver().kind,'stopped')
        self.api.assert_called_once_with('getWebhookInfo')

    def test_administrative_report_has_supervision_counters(self):
        self.metrics.add('receiver_restart',2); self.metrics.add('receiver_fatal')
        self.assertIn('Receiver restarts / watchdog timeouts / fatal: 2 / 0 / 1',private_summary(self.metrics.snapshot({},0)))


class ReadClassificationTests(unittest.TestCase):
    def test_http_errors_classified_for_reads_only(self):
        for status,kind in [(401,'fatal'),(403,'fatal'),(409,'fatal'),(302,'fatal'),(429,'retry'),(500,'retry'),(503,'retry')]:
            with self.subTest(status=status):
                r=Mock(status_code=status); r.json.return_value={'ok':False,'parameters':{'retry_after':23}}
                with patch.object(s,'_telegram_post',return_value=r),self.assertRaises(s.TelegramReadError) as cm:
                    s.telegram_api_request('getUpdates')
                self.assertEqual(s.receiver_read_outcome(cm.exception).kind,kind)
                if status==429: self.assertEqual(cm.exception.retry_after,23)

    def test_malformed_rate_limit_delay_uses_conservative_default(self):
        for bad in (None,False,0,-1,'5'):
            r=Mock(status_code=429); r.json.return_value={'ok':False,'parameters':{'retry_after':bad}}
            with patch.object(s,'_telegram_post',return_value=r),self.assertRaises(s.TelegramReadError) as cm:
                s.telegram_api_request('getWebhookInfo')
            self.assertEqual(cm.exception.retry_after,30)

    def test_tls_failure_not_retried_and_token_hidden(self):
        with patch.object(s,'_telegram_post',side_effect=requests.exceptions.SSLError('synthetic-sensitive-value')),self.assertRaises(requests.exceptions.SSLError) as cm:
            s.telegram_api_request('getWebhookInfo')
        self.assertNotIn('synthetic-sensitive-value',str(cm.exception))
        self.assertEqual(s.receiver_read_outcome(cm.exception),ReceiverOutcome('fatal','read_tls_failure'))

    def test_auth_and_conflict_have_distinct_safe_reasons(self):
        for code,reason in [(401,'read_auth_rejected'),(403,'read_forbidden'),(409,'read_conflict')]:
            self.assertEqual(s.receiver_read_outcome(s.TelegramReadError(code)),ReceiverOutcome('fatal',reason))

    def test_write_error_semantics_unchanged(self):
        r=Mock(status_code=429); r.json.return_value={'ok':False,'error_code':429,'parameters':{'retry_after':9}}
        with patch.object(s,'_telegram_post',return_value=r),self.assertRaises(s.TelegramRejected) as cm:
            s.telegram_api_request('copyMessage')
        self.assertEqual(cm.exception.retry_after,9)


if __name__=='__main__': unittest.main()
