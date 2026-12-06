"""F.5.3 atomic terminal FIFO completion; synthetic reference runtime only."""
from contextlib import ExitStack
import threading
import unittest
from unittest.mock import Mock, patch
import requests
from disaster_recovery import VaultError
from fenced_runtime import IsolatedRuntime
from monitoring import SessionMetrics
from recovery_policy import FreshnessPolicy
from signal_outbox import DurableOutbox, OutboxError, KEY
from test_delivery_state import item
from test_signal_outbox import snap
import test_fenced_runtime as fixtures

s = fixtures.s


class AtomicCompletionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.RuntimeTests('test_retry_same_id_after_durable_429')
        self.addCleanup(self.f.doCleanups); self.f.setUp()
        f=self.f; self.state=f.session.alert.load(); self.out=DurableOutbox(f.session.alert,self.state)
        self.calls=[]; self.serial=0
        self.rt=IsolatedRuntime(f.session,self.transport,s.TelegramRejected,pressure_limit=8,journal_reserve=8,protect_journal=True,atomic_fifo_completion=True)
        self.stack=ExitStack(); self.addCleanup(self.stack.close)
        for name,value in {'STATE_FILE':f.runner/'alert_state.json','_alert_checkpoint':f.session.alert,'_signal_outbox':self.out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':f.stop,'_telegram_stop_event':f.stop,'_session_deadline':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','MAX_WORKERS':1,'_metrics':SessionMetrics()}.items(): self.stack.enter_context(patch.object(s,name,value))
        self.stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('unguarded transport')))
        self.stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))

    def transport(self,method,payload):
        self.calls.append((method,payload.copy())); self.serial+=1
        if method=='getWebhookInfo': return {'url':''}
        if method=='getUpdates': self.f.stop.wait(.005); return []
        return {'message_id':payload.get('message_id',self.serial)}

    def raw(self): return self.f.evidence()['checkpoints']['alert_state.json']

    def cycle(self, rsi=4, symbols=('A-USDT',), *, atomic=True, scan=None):
        with patch.object(s,'get_active_usdt_contracts',return_value=list(symbols)),patch.object(s,'scan_one_timeframe',side_effect=scan or (lambda symbol,tf:item(symbol=symbol,rsi=rsi))):
            return s.scan_cycle(self.state,alert_api=self.rt.alert_api,pressure_limit=8,journal_admit=self.rt.journal_admit,journal_prepare=self.rt.prepare_replay,atomic_fifo_completion=atomic)

    def test_terminal_commit_combines_zone_and_exact_fifo_head(self):
        f=self.f; commits=[]; original=f.store.mirror_checkpoint
        def mirror(*a,**kw):
            result=original(*a,**kw)
            commits.append(self.raw()); return result
        with patch.object(f.store,'mirror_checkpoint',side_effect=mirror):
            r=self.cycle()
        self.assertEqual(r.dispatch_counts,{'sent':1}); self.assertEqual(len(commits),7)
        key='A-USDT|1h'
        self.assertTrue(all(key not in x['zones'] or not x[KEY]['items'] for x in commits))
        before=commits[-3]; self.assertEqual({v['status'] for v in before['deliveries'][key]['destinations'].values()},{'acknowledged'})
        self.assertEqual(len(before[KEY]['items']),1)
        self.assertEqual(commits[-2]['zones'],{key:'long'}); self.assertEqual(commits[-2][KEY]['items'],[])
        self.assertEqual([m for m,p in self.calls],['sendMessage','sendMessage','editMessageText','editMessageText'])
        self.assertEqual(len(f.journal()),4)

    def test_one_less_mirror_per_new_signal_than_default(self):
        f=self.f; count=[]; original=f.store.mirror_checkpoint
        def mirror(*a,**kw): count.append(1); return original(*a,**kw)
        with patch.object(f.store,'mirror_checkpoint',side_effect=mirror):
            self.cycle(symbols=('A-USDT',),atomic=False); old=len(count); count.clear()
            self.cycle(symbols=('B-USDT',),atomic=True); new=len(count)
        self.assertEqual((old,new),(8,7))

    def test_rearm_and_reverse_retains_fifo_and_no_duplicate(self):
        self.cycle(); self.assertEqual(self.cycle().dispatch_counts,{'duplicate_suppressed':1})
        self.assertEqual(self.cycle(rsi=50).dispatch_counts,{'rearmed':1}); self.assertEqual(self.raw()['zones'],{})
        self.assertEqual(self.cycle(rsi=99).dispatch_counts,{'sent':1})
        self.assertEqual(self.raw()['zones'],{'A-USDT|1h':'short'})
        self.assertEqual(len(self.f.journal()),8); self.assertEqual(self.out.depth(),0)

    def test_failure_before_terminal_commit_preserves_acknowledged_head(self):
        f=self.f
        with patch.object(self.out,'complete',side_effect=OSError('fixture before commit')),self.assertRaises(OutboxError): self.cycle()
        self.assertTrue(f.stop.is_set()); raw=self.raw(); self.assertEqual(len(raw[KEY]['items']),1)
        self.assertEqual(raw['zones'],{}); self.assertEqual({v['status'] for v in raw['deliveries']['A-USDT|1h']['destinations'].values()},{'acknowledged'})
        self.assertEqual(len(f.journal()),4)
        f.now+=60000; pin=f.store.reconcile_expired(f.store.inspect()[0],termination_reviewed=True)
        evidence=f.store.recovery_evidence(pin); self.assertFalse(evidence['owned']); self.assertEqual(len(evidence['checkpoints']['alert_state.json'][KEY]['items']),1)
        self.assertEqual(len(self.calls),4) # no recovery network or invented receipt

    def test_lost_terminal_mirror_response_preserves_commit_and_poison(self):
        f=self.f; original=f.store.mirror_checkpoint
        def mirror(*a,**kw):
            receipt=original(*a,**kw)
            raw=self.raw()
            if raw['zones'] and not raw[KEY]['items']: raise TimeoutError('fixture lost commit reply')
            return receipt
        with patch.object(f.store,'mirror_checkpoint',side_effect=mirror),self.assertRaises(OutboxError): self.cycle()
        self.assertTrue(f.stop.is_set()); self.assertTrue(self.out.failed)
        self.assertEqual(self.raw()['zones'],{'A-USDT|1h':'long'}); self.assertEqual(self.raw()[KEY]['items'],[])
        self.assertEqual(len(f.journal()),4); self.assertEqual(len(self.calls),4)

    def test_partial_rejection_keeps_receipt_and_retry_state(self):
        original=self.rt.alert_api
        def transport(method,payload):
            if method=='sendMessage' and payload['chat_id']=='-100456': raise s.TelegramRejected(429,3)
            return self.transport(method,payload)
        from fenced_runtime import retry_api
        self.rt.alert_api=retry_api(self.f.session,'alert',transport,s.TelegramRejected)
        r=self.cycle(); self.assertEqual(r.dispatch_counts,{'partial_delivery':1})
        record=self.raw()['deliveries']['A-USDT|1h']; self.assertEqual(record['destinations']['123']['status'],'acknowledged'); self.assertEqual(record['destinations']['-100456']['status'],'pending'); self.assertEqual(self.raw()['zones'],{})
        self.assertEqual(self.out.depth(),0); self.assertFalse(self.f.stop.is_set()); self.rt.alert_api=original

    def test_unknown_send_never_clears_accepted_head(self):
        from fenced_runtime import retry_api
        fake=Mock(side_effect=requests.exceptions.ReadTimeout())
        self.rt.alert_api=retry_api(self.f.session,'alert',fake,s.TelegramRejected)
        with self.assertRaises(OutboxError): self.cycle()
        self.assertTrue(self.f.stop.is_set()); fake.assert_called_once()
        self.assertEqual(len(self.raw()[KEY]['items']),1); self.assertEqual(self.raw()['zones'],{})
        self.assertEqual(next(iter(self.f.journal().values()))['status'],'exposed')

    def test_atomic_mode_rejects_missing_protection(self):
        with self.assertRaises(ValueError): IsolatedRuntime(self.f.session,Mock(),s.TelegramRejected,atomic_fifo_completion=True)
        with self.assertRaises(OutboxError): s.scan_cycle(self.state,alert_api=self.rt.alert_api,atomic_fifo_completion=True)
        with patch.object(s,'_signal_outbox',None),self.assertRaises(OutboxError): s.process_scan_result(self.state,item(),{},alert_api=self.rt.alert_api,_atomic_fifo_completion=True)
        self.assertEqual(self.calls,[])

    def test_first_send_precedes_last_scan_in_atomic_mode(self):
        first=threading.Event(); last=threading.Event(); observed=[]
        def transport(method,payload):
            if method=='sendMessage' and not first.is_set(): first.set(); observed.append(last.wait(3))
            return self.transport(method,payload)
        from fenced_runtime import retry_api
        self.rt.alert_api=retry_api(self.f.session,'alert',transport,s.TelegramRejected)
        def scan(symbol,tf):
            if symbol=='B-USDT': observed.append(first.wait(3)); last.set()
            return item(symbol=symbol,rsi=4 if symbol=='A-USDT' else 50)
        r=self.cycle(symbols=('A-USDT','B-USDT'),scan=scan)
        self.assertEqual(observed,[True,True]); self.assertEqual(r.dispatch_counts,{'sent':1,'neutral':1})
        self.assertEqual(self.out.depth(),0)

    def test_full_runtime_failed_completion_cannot_flush_tentative_zone(self):
        f=self.f
        with ExitStack() as stack:
            for name,value in {'MANUAL_STATE_FILE':f.runner/'manual_state.json','TELEGRAM_ALLOWED_USER_ID':123,'_active_receiver':None,'_session_publisher':None,'_telegram_stop_event':threading.Event()}.items(): stack.enter_context(patch.object(s,name,value))
            stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=['A-USDT']))
            stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=lambda symbol,tf:item(symbol=symbol,rsi=4)))
            stack.enter_context(patch.object(self.out,'complete',side_effect=OSError('fixture before commit')))
            with self.assertRaises(OutboxError): s._run_session(1,0,self.state,f.session.manual,fenced_runtime=self.rt,max_cycles=1)
            self.assertFalse(s._active_receiver.is_alive())
        raw=self.raw(); self.assertEqual(raw['zones'],{}); self.assertEqual(len(raw[KEY]['items']),1)
        self.assertEqual({v['status'] for v in raw['deliveries']['A-USDT|1h']['destinations'].values()},{'acknowledged'})
        self.assertTrue(f.stop.is_set()); self.assertEqual(len(f.journal()),4)

    def test_acknowledged_fifo_head_completes_without_transport(self):
        # Exercise the exact all-acknowledged branch after a pre-commit fault.
        # This uses a same-process synthetic handoff, not cross-session replay.
        from fenced_session import MirroredSession
        from state_store import session_lock
        f=self.f
        with patch.object(self.out,'complete',side_effect=OSError('fixture before commit')),self.assertRaises(OutboxError): self.cycle()
        f.now+=60000; pin=f.store.reconcile_expired(f.store.inspect()[0],termination_reviewed=True)
        target=f.root/'replacement'; target.mkdir(); lease,_=f.store.claim(target,pin)
        stop=threading.Event(); fake=Mock(side_effect=AssertionError('acknowledged head cannot send'))
        with session_lock(target/'.scanner-session.lock'),ExitStack() as stack:
            session=MirroredSession(f.store,lease,target,stop_requested=stop.is_set,request_stop=stop.set)
            state=session.alert.load(); out=DurableOutbox(session.alert,state)
            rt=IsolatedRuntime(session,fake,s.TelegramRejected,pressure_limit=8,journal_reserve=8,protect_journal=True,atomic_fifo_completion=True)
            for name,value in {'_alert_checkpoint':session.alert,'_signal_outbox':out,'_session_stop_event':stop,'_telegram_stop_event':stop,'_session_deadline':None,'_metrics':SessionMetrics()}.items(): stack.enter_context(patch.object(s,name,value))
            stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=[]))
            report=s.scan_cycle(state,alert_api=rt.alert_api,pressure_limit=8,journal_admit=rt.journal_admit,journal_prepare=rt.prepare_replay,atomic_fifo_completion=True)
            self.assertEqual(report.dispatch_counts,{'duplicate_suppressed':1}); self.assertEqual(out.depth(),0)
            self.assertEqual(state['zones'],{'A-USDT|1h':'long'}); self.assertFalse(stop.is_set())
        fake.assert_not_called(); self.assertEqual(len(f.journal()),4)

    def test_full_runtime_success_preserves_guarded_transport_and_fifo(self):
        f=self.f
        with ExitStack() as stack:
            for name,value in {'MANUAL_STATE_FILE':f.runner/'manual_state.json','TELEGRAM_ALLOWED_USER_ID':123,'_active_receiver':None,'_session_publisher':None,'_telegram_stop_event':threading.Event()}.items(): stack.enter_context(patch.object(s,name,value))
            stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=['A-USDT']))
            stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=lambda symbol,tf:item(symbol=symbol,rsi=4)))
            s._run_session(1,0,self.state,f.session.manual,fenced_runtime=self.rt,max_cycles=1)
            self.assertFalse(s._active_receiver.is_alive())
        self.assertEqual(self.raw()['zones'],{'A-USDT|1h':'long'}); self.assertEqual(self.raw()[KEY]['items'],[])
        self.assertEqual(len(f.journal()),4); self.assertEqual([m for m,p in self.calls].count('sendMessage'),2)

    def test_interrupted_runtime_cannot_flush_tentative_zone(self):
        f=self.f
        with ExitStack() as stack:
            for name,value in {'MANUAL_STATE_FILE':f.runner/'manual_state.json','TELEGRAM_ALLOWED_USER_ID':123,'_active_receiver':None,'_session_publisher':None,'_telegram_stop_event':threading.Event()}.items(): stack.enter_context(patch.object(s,name,value))
            stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=['A-USDT']))
            stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=lambda symbol,tf:item(symbol=symbol,rsi=4)))
            stack.enter_context(patch.object(self.out,'complete',side_effect=KeyboardInterrupt()))
            with self.assertRaises(OutboxError): s._run_session(1,0,self.state,f.session.manual,fenced_runtime=self.rt,max_cycles=1)
            self.assertFalse(s._active_receiver.is_alive())
        self.assertEqual(self.raw()['zones'],{}); self.assertEqual(len(self.raw()[KEY]['items']),1)
        self.assertEqual(len(f.journal()),4)
