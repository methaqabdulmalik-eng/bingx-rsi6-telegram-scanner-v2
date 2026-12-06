"""F.3.6 actual scanner/receiver integration with synthetic transports only."""
from contextlib import ExitStack
from datetime import datetime,timezone
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch
import requests
from delivery_state import new_record
from disaster_recovery import VaultError
from fenced_session import MirroredSession
from fenced_vault import FencedVault
from fenced_runtime import FencedReceiver,retry_api,IsolatedRuntime
from manual_publisher import ManualPublisher
from operation_identity import alert_text
from session_state import initialize
from state_store import session_lock
from test_baseline import s
from test_manual_publisher import update

class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.stack=ExitStack(); self.addCleanup(self.stack.close)
        self.root=Path(self.stack.enter_context(tempfile.TemporaryDirectory())); source=self.root/'source'; source.mkdir(); initialize(source,123,'-100456')
        self.runner=self.root/'runner'; self.runner.mkdir(); self.now=10000; self.mono=10
        self.store,pin=FencedVault.create(self.root/'vault','fixture/scanner',bytes(range(32)),source,clock=lambda:self.now)
        self.lease,_=self.store.claim(self.runner,pin,ttl_ms=60000)
        self.stack.enter_context(session_lock(self.runner/'.scanner-session.lock'))
        self.stop=threading.Event(); self.session=MirroredSession(self.store,self.lease,self.runner,stop_requested=self.stop.is_set,request_stop=self.stop.set)
    def evidence(self): return self.store.recovery_evidence(self.store.inspect()[0])
    def journal(self): return self.evidence()['journal']
    def manual(self,api=lambda *a:{'message_id':99}):
        return ManualPublisher(self.runner/'manual_state.json',123,'-100456',api,s.TelegramRejected,clock=lambda:self.now/1000,checkpoint=self.session.manual,stop_requested=self.stop.is_set)
    def alert(self):
        st=self.session.alert.load(); f=dict(symbol='A-USDT',timeframe='1h',direction='LONG',price='12.3',rsi=4,detected_at=datetime.now(timezone.utc),detected_monotonic=time.monotonic(),volume_text='N/A',candle_time=0,candle_status='Live'); r=new_record('long',f,['123']); r['destinations']['123']['status']='in_flight'; st['deliveries']={'A-USDT|1h':r}; self.session.alert.save(st)
        return {'chat_id':'123','text':alert_text(r),'parse_mode':'HTML'}
    def advance(self):
        st=self.session.alert.verify()[1]; self.session.alert.save(st)
    def receiver(self,results):
        fake=Mock(side_effect=[{'url':''},*results]); poll=FencedReceiver(self.session,fake,clock=lambda:self.mono); self.assertTrue(poll.check_webhook()); return poll,fake
    def test_retry_same_id_after_durable_429(self):
        payload=self.alert(); fake=Mock(side_effect=[s.TelegramRejected(429,5),{'message_id':7}]); api=retry_api(self.session,'alert',fake,s.TelegramRejected)
        with self.assertRaises(s.TelegramRejected) as ctx: api('sendMessage',payload)
        self.assertEqual(ctx.exception.retry_after,5); self.assertFalse(self.stop.is_set()); self.assertEqual(next(iter(self.journal().values()))['status'],'rejected')
        self.advance(); self.now+=4999
        with self.assertRaises(s.TelegramRejected) as ctx: api('sendMessage',payload)
        self.assertEqual(ctx.exception.retry_after,1); self.assertEqual(fake.call_count,1)
        self.now+=1; api('sendMessage',payload); self.assertEqual(fake.call_count,2)
        row=next(iter(self.journal().values())); self.assertEqual(row['receipts'],[7]); self.assertEqual(len(row['rejections']),1); self.assertEqual(len(self.journal()),1)
    def test_connect_timeout_retried_only_after_cooldown(self):
        p=self.alert(); fake=Mock(side_effect=[requests.exceptions.ConnectTimeout(),{'message_id':7}]); api=retry_api(self.session,'alert',fake,s.TelegramRejected)
        with self.assertRaises(requests.exceptions.ConnectTimeout): api('sendMessage',p)
        self.advance(); self.now+=2000; api('sendMessage',p); self.assertEqual(fake.call_count,2)
    def test_unknown_read_timeout_never_retried(self):
        p=self.alert(); fake=Mock(side_effect=requests.exceptions.ReadTimeout()); api=retry_api(self.session,'alert',fake,s.TelegramRejected)
        with self.assertRaises(requests.exceptions.ReadTimeout): api('sendMessage',p)
        self.assertTrue(self.stop.is_set()); self.assertEqual(next(iter(self.journal().values()))['status'],'exposed')
        with self.assertRaises(VaultError): api('sendMessage',p)
        fake.assert_called_once()
    def test_rejection_save_failure_not_reported_as_safe_retry(self):
        p=self.alert(); fake=Mock(side_effect=s.TelegramRejected(429,1)); api=retry_api(self.session,'alert',fake,s.TelegramRejected)
        with patch.object(self.store,'record_rejection',side_effect=requests.exceptions.ConnectTimeout()),self.assertRaises(VaultError): api('sendMessage',p)
        self.assertTrue(self.stop.is_set()); self.assertEqual(next(iter(self.journal().values()))['status'],'exposed')
    def test_non429_no_retry(self):
        p=self.alert(); fake=Mock(side_effect=s.TelegramRejected(403)); api=retry_api(self.session,'alert',fake,s.TelegramRejected)
        with self.assertRaises(s.TelegramRejected): api('sendMessage',p)
        self.advance(); self.now+=10000
        with self.assertRaises(VaultError): api('sendMessage',p)
        fake.assert_called_once()
    def test_budget_four_attempts(self):
        p=self.alert(); fake=Mock(side_effect=s.TelegramRejected(429,1)); api=retry_api(self.session,'alert',fake,s.TelegramRejected)
        for _ in range(4):
            with self.assertRaises(s.TelegramRejected): api('sendMessage',p)
            self.advance(); self.now+=16000 if _<2 else 8000
            # Keep the fixture lease active (clock independent of alert freshness).
            self.store.renew(self.lease,ttl_ms=60000)
        with self.assertRaises(VaultError): api('sendMessage',p)
        self.assertEqual(fake.call_count,4); self.assertEqual(len(next(iter(self.journal().values()))['rejections']),4)
    def test_retry_requires_checkpoint_advance(self):
        p=self.alert(); fake=Mock(side_effect=s.TelegramRejected(429,1)); api=retry_api(self.session,'alert',fake,s.TelegramRejected)
        with self.assertRaises(s.TelegramRejected): api('sendMessage',p)
        self.now+=2000
        with self.assertRaises(VaultError): api('sendMessage',p)
        fake.assert_called_once()
    def test_manual_retry_keeps_existing_p11_cooldown_and_receipts(self):
        fake=Mock(side_effect=[s.TelegramRejected(429,3),{'message_id':51},{'message_id':52}]); pub=self.manual(retry_api(self.session,'manual',fake,s.TelegramRejected)); pub.ingest([update(text='fixture')]); self.assertTrue(pub.run_one()); self.assertEqual(pub.records['9']['status'],'pending'); self.assertFalse(self.stop.is_set()); self.assertFalse(pub.run_one()); self.now+=3000; self.assertTrue(pub.run_one()); self.assertEqual(pub.records['9']['destination_id'],51); self.assertEqual(fake.call_count,3); self.assertEqual(len(self.journal()),2)
    def test_offset_authorized_only_after_mirrored_ingest(self):
        pub=self.manual(); poll,fake=self.receiver([[update(text='fixture')],[]]); poll.poll(pub); self.assertNotIn('offset',fake.call_args.args[1]); proof=self.evidence()['checkpoints']['manual_state.json']['manual']; self.assertIn('9',proof['records']); self.assertEqual(proof['receiver_batch']['next_offset'],update(text='fixture')['update_id']+1); poll.poll(pub); self.assertEqual(fake.call_args.args[1]['offset'],proof['receiver_batch']['next_offset'])
    def test_empty_batch_drops_offset(self):
        pub=self.manual(); poll,fake=self.receiver([[update(text='fixture')],[],[]]); poll.poll(pub); poll.poll(pub); poll.poll(pub); self.assertNotIn('offset',fake.call_args.args[1])
    def test_expired_permit_drops_offset(self):
        pub=self.manual(); poll,fake=self.receiver([[update(text='fixture')],[]]); poll.poll(pub); self.mono+=61; poll.poll(pub); self.assertNotIn('offset',fake.call_args.args[1])
    def test_failed_ingest_does_not_confirm(self):
        pub=self.manual(); poll,fake=self.receiver([[update(text='fixture')],[]]);
        with patch.object(self.store,'mirror_checkpoint',side_effect=OSError()),self.assertRaises(VaultError): poll.poll(pub)
        self.assertTrue(self.stop.is_set()); self.assertNotIn('receiver_batch',self.evidence()['checkpoints']['manual_state.json']['manual']); self.assertEqual(fake.call_count,2)
        with self.assertRaises(VaultError): poll.poll(pub)
        self.assertEqual(fake.call_count,2)
    def test_lost_poll_response_drops_permit(self):
        pub=self.manual(); poll,fake=self.receiver([[update(text='fixture')],requests.exceptions.ReadTimeout(),[]]); poll.poll(pub)
        with self.assertRaises(requests.exceptions.ReadTimeout): poll.poll(pub)
        poll.poll(pub); self.assertNotIn('offset',fake.call_args.args[1])
    def test_webhook_active_blocks_poll(self):
        pub=self.manual(); fake=Mock(return_value={'url':'fixture'}); poll=FencedReceiver(self.session,fake); self.assertFalse(poll.check_webhook())
        with self.assertRaises(VaultError): poll.poll(pub)
        fake.assert_called_once()
    def test_second_receiver_rejected(self):
        self.receiver([])
        with self.assertRaises(VaultError): FencedReceiver(self.session,Mock())
    def test_expired_owner_blocks_poll_before_transport(self):
        pub=self.manual(); poll,fake=self.receiver([[]]); self.now+=60000
        with self.assertRaises(VaultError): poll.poll(pub)
        fake.assert_called_once()
    def test_expired_owner_after_response_no_ingest(self):
        pub=self.manual(); poll,fake=self.receiver([])
        def late(*a): self.now+=60000; return [update(text='fixture')]
        fake.side_effect=late
        with self.assertRaises(VaultError): poll.poll(pub)
        self.assertNotIn('9',self.evidence()['checkpoints']['manual_state.json']['manual']['records'])
    def test_invalid_batch_no_permit(self):
        pub=self.manual(); poll,fake=self.receiver([[{'update_id':True}],[]]);
        with self.assertRaises(VaultError): poll.poll(pub)
        with self.assertRaises(VaultError): poll.poll(pub)
        self.assertEqual(fake.call_count,2)
    def test_receiver_binding_shared_across_adapter_instances(self):
        self.receiver([])
        peer=MirroredSession(self.store,self.lease,self.runner)
        with self.assertRaises(VaultError): FencedReceiver(peer,Mock())
    def test_ignored_update_proof_mirrored(self):
        pub=self.manual(); poll,fake=self.receiver([[{'update_id':55}],[]]); poll.poll(pub)
        st=self.evidence()['checkpoints']['manual_state.json']['manual']; self.assertEqual(st['records'],{}); self.assertEqual(st['receiver_batch']['next_offset'],56)
        poll.poll(pub); self.assertEqual(fake.call_args.args[1]['offset'],56)
    def test_lost_mirror_response_retains_batch_but_never_acknowledges(self):
        pub=self.manual(); poll,fake=self.receiver([[update(text='fixture')],[]]); mirror=self.store.mirror_checkpoint
        def lose(*args): mirror(*args); raise requests.exceptions.ConnectTimeout()
        with patch.object(self.store,'mirror_checkpoint',side_effect=lose),self.assertRaises(VaultError): poll.poll(pub)
        self.assertTrue(self.stop.is_set()); self.assertIn('9',self.evidence()['checkpoints']['manual_state.json']['manual']['records'])
        with self.assertRaises(VaultError): poll.poll(pub)
        self.assertEqual(fake.call_count,2)
    def test_batch_below_confirmed_offset_refused(self):
        pub=self.manual(); u=update(text='fixture'); poll,fake=self.receiver([[u],[u]]); poll.poll(pub)
        with self.assertRaises(VaultError): poll.poll(pub)
        self.assertTrue(self.stop.is_set())
    def test_duplicate_update_id_conflict_rejected(self):
        pub=self.manual(); u=update(text='fixture'); poll,fake=self.receiver([[u,dict(u,message={})]])
        with self.assertRaises(VaultError): poll.poll(pub)
        self.assertEqual(self.evidence()['checkpoints']['manual_state.json']['manual']['records'],{})
    def test_delayed_save_cannot_extend_offset_permit(self):
        pub=self.manual(); poll,fake=self.receiver([[update(text='fixture')],[]]); save=self.store.mirror_checkpoint
        def slow(*args): result=save(*args); self.mono+=61; return result
        with patch.object(self.store,'mirror_checkpoint',side_effect=slow): poll.poll(pub)
        poll.poll(pub); self.assertNotIn('offset',fake.call_args.args[1])
    def test_wrong_receiver_token_rejected(self):
        pub=self.manual(); poll,fake=self.receiver([[]]); poll.token='0'*64
        with self.assertRaises(VaultError): poll.poll(pub)
        fake.assert_called_once()
    def test_receiver_loop_uses_only_fenced_transport(self):
        pub=self.manual(); calls=[]
        def transport(method,payload):
            calls.append((method,payload));
            if method=='getWebhookInfo': return {'url':''}
            if len(calls)==2: return [update(text='fixture')]
            self.stop.set(); return []
        receiver=FencedReceiver(self.session,transport)
        with patch.object(s,'_telegram_stop_event',self.stop),patch.object(s,'telegram_api_request',side_effect=AssertionError('unguarded')):
            outcome=s.telegram_receiver(publisher=pub,fenced_receiver=receiver)
        # A stop concurrent with the final response is deliberately fail closed.
        self.assertIn(outcome.kind,('fatal','stopped')); self.assertEqual([m for m,p in calls],['getWebhookInfo','getUpdates','getUpdates']); self.assertIn('offset',calls[-1][1])
    def test_scanner_retry_path_independent_dispatch(self):
        from test_delivery_state import item
        from monitoring import SessionMetrics
        from recovery_policy import FreshnessPolicy
        from signal_outbox import DurableOutbox
        st=self.session.alert.load(); out=DurableOutbox(self.session.alert,st); first=threading.Event(); last=threading.Event(); observed=[]; calls=[]
        def fake(method,payload):
            calls.append(method)
            if not first.is_set(): first.set(); observed.append(last.wait(3))
            return {'message_id':payload.get('message_id',len(calls))}
        def scan(symbol,tf):
            if symbol=='B-USDT': observed.append(first.wait(3)); last.set()
            return item(symbol=symbol,rsi=4 if symbol=='A-USDT' else 50)
        with ExitStack() as stack:
            for name,value in {'STATE_FILE':self.runner/'alert_state.json','_alert_checkpoint':self.session.alert,'_signal_outbox':out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':self.stop,'_telegram_stop_event':self.stop,'_session_deadline':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','MAX_WORKERS':1,'_metrics':SessionMetrics()}.items(): stack.enter_context(patch.object(s,name,value))
            stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=['A-USDT','B-USDT']))
            stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))
            stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=scan))
            stack.enter_context(patch.object(s,'telegram_api_request',side_effect=retry_api(self.session,'alert',fake,s.TelegramRejected)))
            report=s.scan_cycle(st)
        self.assertEqual(observed,[True,True]); self.assertEqual(report.dispatch_counts,{'sent':1,'neutral':1}); self.assertEqual(calls,['sendMessage','sendMessage','editMessageText','editMessageText'])

    def test_lost_rejection_commit_response_requires_review(self):
        p=self.alert(); fake=Mock(side_effect=s.TelegramRejected(429,1)); api=retry_api(self.session,'alert',fake,s.TelegramRejected); save=self.store.record_rejection
        def lose(*a,**kw): save(*a,**kw); raise requests.exceptions.ConnectTimeout()
        with patch.object(self.store,'record_rejection',side_effect=lose),self.assertRaises(VaultError): api('sendMessage',p)
        self.assertEqual(next(iter(self.journal().values()))['status'],'rejected'); self.assertTrue(self.stop.is_set())
        with self.assertRaises(VaultError): api('sendMessage',p)
        fake.assert_called_once()
    def test_ack_storage_timeout_is_not_a_confirmed_network_rejection(self):
        p=self.alert(); fake=Mock(return_value={'message_id':7}); api=retry_api(self.session,'alert',fake,s.TelegramRejected)
        with patch.object(self.store,'acknowledge',side_effect=requests.exceptions.ConnectTimeout()),self.assertRaises(VaultError): api('sendMessage',p)
        self.assertEqual(next(iter(self.journal().values()))['status'],'exposed'); self.assertTrue(self.stop.is_set())
    def test_expiry_after_proof_verification_drops_offset(self):
        pub=self.manual(); poll,fake=self.receiver([[update(text='fixture')],[]]); poll.poll(pub); verify=self.store.verify_receiver
        def slow(*a,**kw):
            verify(*a,**kw)
            if kw.get('proof') is not None: self.mono+=61
        with patch.object(self.store,'verify_receiver',side_effect=slow): poll.poll(pub)
        self.assertNotIn('offset',fake.call_args.args[1])
    def test_replacement_epoch_never_reuses_durable_offset(self):
        pub=self.manual(); poll,fake=self.receiver([[update(text='fixture')]]); poll.poll(pub); self.now+=60000
        pin=self.store.retire_unexposed(self.store.inspect()[0],termination_reviewed=True)
        target=self.root/'replacement'; target.mkdir(); lease,_=self.store.claim(target,pin)
        with session_lock(target/'.scanner-session.lock'):
            session=MirroredSession(self.store,lease,target); peer=Mock(side_effect=[{'url':''},[]]); receiver=FencedReceiver(session,peer)
            pub=ManualPublisher(target/'manual_state.json',123,'-100456',Mock(),s.TelegramRejected,checkpoint=session.manual)
            self.assertTrue(receiver.check_webhook()); receiver.poll(pub)
            self.assertNotIn('offset',peer.call_args.args[1]); self.assertIn('9',pub.records)
    def test_scanner_retries_only_rejected_destination(self):
        from test_delivery_state import item
        from monitoring import SessionMetrics
        from recovery_policy import FreshnessPolicy
        from signal_outbox import DurableOutbox
        st=self.session.alert.load(); out=DurableOutbox(self.session.alert,st); sent=[]
        def fake(method,payload):
            if method=='sendMessage':
                sent.append(payload['chat_id'])
                if len(sent)==1: raise s.TelegramRejected(429,3)
            return {'message_id':payload.get('message_id',len(sent)+10)}
        with ExitStack() as stack:
            for name,value in {'STATE_FILE':self.runner/'alert_state.json','_alert_checkpoint':self.session.alert,'_signal_outbox':out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':self.stop,'_telegram_stop_event':self.stop,'_session_deadline':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','MAX_WORKERS':1,'_metrics':SessionMetrics()}.items(): stack.enter_context(patch.object(s,name,value))
            stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=['A-USDT']))
            stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))
            stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=lambda symbol,tf:item(symbol=symbol)))
            stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('unguarded')))
            stack.enter_context(patch.object(s.time,'time',side_effect=lambda:self.now/1000))
            api=retry_api(self.session,'alert',fake,s.TelegramRejected)
            report=s.scan_cycle(st,alert_api=api); self.assertEqual(report.dispatch_counts,{'partial_delivery':1})
            self.now+=2999; s.scan_cycle(st,alert_api=api); self.assertEqual(sent,['123','-100456'])
            self.now+=1; report=s.scan_cycle(st,alert_api=api); self.assertEqual(report.dispatch_counts,{'sent':1})
        self.assertEqual(sent,['123','-100456','123']); self.assertEqual(st['zones'],{'A-USDT|1h':'long'})
        self.assertEqual(sum(r['method']=='sendMessage' for r in self.journal().values()),2)

    def test_retry_then_acknowledged_reconciliation_retains_history(self):
        p=self.alert(); fake=Mock(side_effect=[s.TelegramRejected(429,2),{'message_id':77}]); api=retry_api(self.session,'alert',fake,s.TelegramRejected)
        with self.assertRaises(s.TelegramRejected): api('sendMessage',p)
        self.advance(); self.now+=2000; api('sendMessage',p); self.now=70000
        pin=self.store.reconcile_expired(self.store.inspect()[0],termination_reviewed=True)
        e=self.store.recovery_evidence(pin); self.assertFalse(e['owned']); self.assertEqual(e['checkpoints']['alert_state.json']['deliveries']['A-USDT|1h']['destinations']['123']['message_id'],77)
        row=next(iter(e['journal'].values())); self.assertEqual(len(row['rejections']),1); self.assertEqual(row['receipts'],[77]); self.assertEqual(fake.call_count,2)
    def test_rejected_epoch_remains_blocked_without_reconciliation_policy(self):
        p=self.alert(); api=retry_api(self.session,'alert',Mock(side_effect=s.TelegramRejected(429,2)),s.TelegramRejected)
        with self.assertRaises(s.TelegramRejected): api('sendMessage',p)
        pin=self.store.inspect()[0]; self.now=70000
        with self.assertRaises(VaultError): self.store.reconcile_expired(pin,termination_reviewed=True)
        self.assertEqual(self.store.inspect()[0],pin)
    def test_supervisor_webhook_recheck_drops_previous_permit(self):
        pub=self.manual(); fake=Mock(side_effect=[{'url':''},[update(text='fixture')],{'url':''},[]]); poll=FencedReceiver(self.session,fake,clock=lambda:self.mono)
        self.assertTrue(poll.check_webhook()); poll.poll(pub); self.assertTrue(poll.check_webhook()); poll.poll(pub); self.assertNotIn('offset',fake.call_args.args[1])
    def test_concurrent_poll_rejected_while_first_in_flight(self):
        from concurrent.futures import ThreadPoolExecutor
        pub=self.manual(); started=threading.Event(); finish=threading.Event()
        def fake(method,payload):
            if method=='getWebhookInfo': return {'url':''}
            started.set(); self.assertTrue(finish.wait(3)); return []
        poll=FencedReceiver(self.session,fake); self.assertTrue(poll.check_webhook())
        with ThreadPoolExecutor(max_workers=1) as pool:
            work=pool.submit(poll.poll,pub); self.assertTrue(started.wait(3))
            try:
                with self.assertRaises(VaultError): poll.poll(pub)
            finally: finish.set()
            self.assertEqual(work.result(timeout=3),[])

    def test_full_bounded_session_with_real_supervisor_and_dispatch(self):
        from test_delivery_state import item
        from recovery_policy import FreshnessPolicy
        from signal_outbox import DurableOutbox
        st=self.session.alert.load(); out=DurableOutbox(self.session.alert,st)
        first_alert=threading.Event(); scan_end=threading.Event(); copied=threading.Event(); polls=0; calls=[]
        def transport(method,payload):
            nonlocal polls
            calls.append((method,dict(payload)))
            if method=='getWebhookInfo': return {'url':''}
            if method=='getUpdates':
                polls+=1
                if polls==1: return [update(text='fixture')]
                # Bounded long-poll simulation; avoid CPU spin. Stop is observed
                # as a normal loop exit by the receiver after the cycle.
                if self.stop.wait(.005): return []
                return []
            if method=='copyMessage': copied.set(); return {'message_id':100}
            if method=='sendMessage' and payload.get('parse_mode')=='HTML' and not first_alert.is_set():
                first_alert.set(); self.assertTrue(scan_end.wait(3))
            return {'message_id':payload.get('message_id',101 if method=='sendMessage' else 102)}
        runtime=IsolatedRuntime(self.session,transport,s.TelegramRejected)
        def scan(symbol,tf):
            if symbol=='B-USDT':
                self.assertTrue(first_alert.wait(3)); self.assertTrue(copied.wait(3)); scan_end.set()
            return item(symbol=symbol,rsi=4 if symbol=='A-USDT' else 50)
        with ExitStack() as stack:
            for name,value in {'STATE_FILE':self.runner/'alert_state.json','MANUAL_STATE_FILE':self.runner/'manual_state.json','_alert_checkpoint':self.session.alert,'_signal_outbox':out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':self.stop,'_telegram_stop_event':self.stop,'_session_deadline':None,'_active_receiver':None,'_session_publisher':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','TELEGRAM_ALLOWED_USER_ID':123,'MAX_WORKERS':1}.items(): stack.enter_context(patch.object(s,name,value))
            stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=['A-USDT','B-USDT']))
            stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))
            stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=scan))
            stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('unguarded transport')))
            # Separate receiver stop from session failure, like normal scanner.
            receiver_stop=threading.Event(); stack.enter_context(patch.object(s,'_telegram_stop_event',receiver_stop))
            s._run_session(1,0,st,self.session.manual,fenced_runtime=runtime,max_cycles=1)
            self.assertFalse(s._active_receiver.is_alive())
        self.assertTrue(first_alert.is_set() and copied.is_set() and scan_end.is_set())
        e=self.evidence(); self.assertEqual(e['checkpoints']['alert_state.json']['zones'],{'A-USDT|1h':'long'})
        self.assertEqual(e['checkpoints']['manual_state.json']['manual']['records']['9']['destination_id'],100)
        self.assertEqual(len(e['journal']),6)

if __name__=='__main__': unittest.main()
