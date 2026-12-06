"""F.3.8 isolated regression probes; all transports synthetic."""
import unittest
from unittest.mock import Mock, patch
import test_fenced_runtime as fixtures
from disaster_recovery import VaultError
from fenced_runtime import retry_api
from recovery_policy import FreshnessPolicy


class FinalFenceTests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.RuntimeTests('test_retry_same_id_after_durable_429')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def test_expiry_during_final_alert_freshness_check(self):
        f=self.f; p=f.alert(); fake=Mock(return_value={'message_id':7})
        check=FreshnessPolicy.check
        def expire(policy,*args):
            check(policy,*args); f.now+=60000
        with patch.object(FreshnessPolicy,'check',expire):
            with self.assertRaises(VaultError):
                retry_api(f.session,'alert',fake,fixtures.s.TelegramRejected)('sendMessage',p)
        fake.assert_not_called()
        self.assertEqual(next(iter(f.journal().values()))['status'],'exposed')

    def test_expiry_during_poll_timeout_calculation(self):
        f=self.f; pub=f.manual(); poll,fake=f.receiver([[]])
        def expire():
            f.now+=60000; return 20
        with patch.object(pub,'poll_timeout',side_effect=expire):
            with self.assertRaises(VaultError): poll.poll(pub)
        self.assertEqual(fake.call_count,1)

    def test_rejected_alert_retired_without_receipt_and_blocked_in_next_epoch(self):
        from fenced_session import MirroredSession
        from state_store import session_lock
        f=self.f; p=f.alert(); fake=Mock(side_effect=fixtures.s.TelegramRejected(429,2))
        with self.assertRaises(fixtures.s.TelegramRejected):
            retry_api(f.session,'alert',fake,fixtures.s.TelegramRejected)('sendMessage',p)
        pin=f.store.inspect()[0]; f.now+=60000
        with self.assertRaises(VaultError): f.store.retire_rejected_epoch(pin,termination_reviewed=True)
        pin=f.store.retire_rejected_epoch(pin,termination_reviewed=True,cancel_confirmed=True)
        evidence=f.store.recovery_evidence(pin); self.assertFalse(evidence['owned'])
        row=next(iter(evidence['journal'].values())); self.assertEqual(row['status'],'retired_rejection'); self.assertEqual(row['receipts'],[]); self.assertEqual(len(row['rejections']),1)
        state=evidence['checkpoints']['alert_state.json']; self.assertEqual(state['signal_quarantine']['blocked'],{'A-USDT|1h':'retired_rejection'}); self.assertIn('A-USDT|1h',state['deliveries'])
        target=f.root/'replacement'; target.mkdir(); lease,_=f.store.claim(target,pin)
        with session_lock(target/'.scanner-session.lock'):
            sess=MirroredSession(f.store,lease,target); st=sess.alert.verify()[1]; st['deliveries']['A-USDT|1h']['destinations']['123']['status']='in_flight'; sess.alert.save(st)
            with self.assertRaises(VaultError): retry_api(sess,'alert',fake,fixtures.s.TelegramRejected)('sendMessage',p)
        fake.assert_called_once()

    def test_ambiguous_epoch_not_retired(self):
        import requests
        f=self.f; p=f.alert(); fake=Mock(side_effect=requests.exceptions.ReadTimeout())
        with self.assertRaises(requests.exceptions.ReadTimeout): retry_api(f.session,'alert',fake,fixtures.s.TelegramRejected)('sendMessage',p)
        pin=f.store.inspect()[0]; f.now+=60000
        with self.assertRaises(VaultError): f.store.retire_rejected_epoch(pin,termination_reviewed=True,cancel_confirmed=True)
        self.assertEqual(f.store.inspect()[0],pin)

    def test_rejected_manual_retired_as_failed_not_acknowledged(self):
        f=self.f; fake=Mock(side_effect=fixtures.s.TelegramRejected(429,2)); pub=f.manual(retry_api(f.session,'manual',fake,fixtures.s.TelegramRejected))
        pub.ingest([fixtures.update(text='fixture')]); self.assertTrue(pub.run_one()); self.assertEqual(pub.records['9']['status'],'pending')
        pin=f.store.inspect()[0]; f.now+=60000
        pin=f.store.retire_rejected_epoch(pin,termination_reviewed=True,cancel_confirmed=True)
        e=f.store.recovery_evidence(pin); rec=e['checkpoints']['manual_state.json']['manual']['records']['9']
        self.assertEqual(rec['status'],'failed'); self.assertNotIn('destination_id',rec); self.assertFalse(e['owned']); fake.assert_called_once()

    def test_conflicting_rejection_cannot_retire(self):
        f=self.f; p=f.alert(); fake=Mock(side_effect=fixtures.s.TelegramRejected(429,2))
        with self.assertRaises(fixtures.s.TelegramRejected): retry_api(f.session,'alert',fake,fixtures.s.TelegramRejected)('sendMessage',p)
        st=f.session.alert.verify()[1]; st['deliveries']['A-USDT|1h']['destinations']['123']={'status':'acknowledged','message_id':77}; f.session.alert.save(st)
        pin=f.store.inspect()[0]; f.now+=60000
        with self.assertRaises(VaultError): f.store.retire_rejected_epoch(pin,termination_reviewed=True,cancel_confirmed=True)
        self.assertEqual(f.store.inspect()[0],pin)

    def test_quarantine_old_fifo_and_preserve_other_pair_dispatch(self):
        from contextlib import ExitStack
        from datetime import datetime, timezone, timedelta
        from monitoring import SessionMetrics
        from signal_outbox import DurableOutbox
        from test_signal_outbox import snap
        from test_delivery_state import item
        f=self.f; f.alert(); st=f.session.alert.verify()[1]
        st['deliveries']['A-USDT|1h']['snapshot']['detected_at']=(datetime.now(timezone.utc)-timedelta(seconds=121)).isoformat()
        st['deliveries']['A-USDT|1h']['destinations']['123']={'status':'uncertain'}
        f.session.alert.save(st); st=f.session.alert.load(); out=DurableOutbox(f.session.alert,st)
        old=snap(); old['detected_at']=(datetime.now(timezone.utc)-timedelta(seconds=121)).isoformat(); first=out.enqueue(old)
        original=st['deliveries']['A-USDT|1h'].copy(); calls=[]
        def transport(method,payload):
            calls.append(method); return {'message_id':payload.get('message_id',len(calls))}
        with ExitStack() as stack:
            s=fixtures.s
            for name,value in {'STATE_FILE':f.runner/'alert_state.json','_alert_checkpoint':f.session.alert,'_signal_outbox':out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':f.stop,'_telegram_stop_event':f.stop,'_session_deadline':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','MAX_WORKERS':1,'_metrics':SessionMetrics()}.items(): stack.enter_context(patch.object(s,name,value))
            stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=['A-USDT','B-USDT']))
            stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))
            stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=lambda symbol,tf:item(symbol=symbol,rsi=4)))
            stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('unguarded')))
            report=s.scan_cycle(st,alert_api=retry_api(f.session,'alert',transport,s.TelegramRejected),isolate_stale=True)
        self.assertEqual(report.dispatch_counts,{'quarantined':2,'sent':1}); self.assertEqual(calls,['sendMessage','sendMessage','editMessageText','editMessageText']); self.assertFalse(f.stop.is_set())
        raw=f.evidence()['checkpoints']['alert_state.json']; self.assertEqual(raw['deliveries']['A-USDT|1h'],original); self.assertEqual(raw['signal_quarantine']['entries'][0],first); self.assertEqual(raw['signal_outbox']['items'],[]); self.assertEqual(raw['zones']['B-USDT|1h'],'long')

    def test_quarantine_validation_rejects_pending_overlap(self):
        from recovery_closure import validate_quarantine
        from signal_outbox import DurableOutbox, OutboxError
        from test_signal_outbox import snap
        f=self.f; st=f.session.alert.load(); out=DurableOutbox(f.session.alert,st); e=out.enqueue(snap()); raw=f.session.alert.verify()[1]
        raw['signal_quarantine']={'blocked':{'A-USDT|1h':'stale_observation'},'entries':[e]}
        with self.assertRaises(OutboxError): validate_quarantine(raw)

    def test_quarantine_preflight_refuses_legacy_runtime(self):
        from recovery_policy import FreshnessError
        with self.assertRaises(FreshnessError): FreshnessPolicy().preflight([],{'zones':{},'signal_quarantine':{'blocked':{'A-USDT|1h':'stale_observation'},'entries':[]}})

    def test_quarantine_capacity_no_eviction(self):
        from recovery_closure import block_pair
        from signal_outbox import OutboxError
        st={'zones':{}}; block_pair(st,'A-USDT|1h','stale_observation')
        with patch('recovery_closure.MAX_QUARANTINED',1),self.assertRaises(OutboxError): block_pair(st,'B-USDT|1h','stale_observation')
        self.assertIn('A-USDT|1h',st['signal_quarantine']['blocked'])

    def test_mixed_acknowledged_and_rejected_epoch_cannot_retire(self):
        f=self.f; p=f.alert(); fake=Mock(side_effect=fixtures.s.TelegramRejected(429,2))
        with self.assertRaises(fixtures.s.TelegramRejected): retry_api(f.session,'alert',fake,fixtures.s.TelegramRejected)('sendMessage',p)
        pub=f.manual(retry_api(f.session,'manual',Mock(return_value={'message_id':7}),fixtures.s.TelegramRejected)); pub.ingest([fixtures.update(text='fixture')]); self.assertTrue(pub.run_one())
        pin=f.store.inspect()[0]; f.now+=60000
        with self.assertRaises(VaultError): f.store.retire_rejected_epoch(pin,termination_reviewed=True,cancel_confirmed=True)
        self.assertEqual(f.store.inspect()[0],pin); self.assertTrue(f.evidence()['owned'])

    def test_configured_freshness_not_relaxed_by_adapter(self):
        from datetime import datetime,timezone,timedelta
        f=self.f; p=f.alert(); fake=Mock(return_value={'message_id':7})
        policy=FreshnessPolicy(max_age=1,clock=lambda:datetime.now(timezone.utc)+timedelta(seconds=2))
        with self.assertRaises(VaultError): retry_api(f.session,'alert',fake,fixtures.s.TelegramRejected,freshness_policy=policy)('sendMessage',p)
        fake.assert_not_called()

    def test_direct_guarded_adapter_cannot_bypass_quarantine(self):
        from recovery_closure import block_pair
        f=self.f; p=f.alert(); st=f.session.alert.verify()[1]; block_pair(st,'A-USDT|1h','stale_observation'); f.session.alert.save(st); fake=Mock(return_value={'message_id':7})
        with self.assertRaises(VaultError): retry_api(f.session,'alert',fake,fixtures.s.TelegramRejected)('sendMessage',p)
        fake.assert_not_called(); self.assertEqual(f.journal(),{})
