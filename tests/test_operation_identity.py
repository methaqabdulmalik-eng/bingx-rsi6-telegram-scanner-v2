"""F.3.4 offline logical identity, exact evidence and fail-closed recovery."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from delivery_state import new_record
from disaster_recovery import VaultError
from fenced_session import MirroredSession
from fenced_vault import FencedVault, ReferenceTransport
from operation_identity import alert_text, episode, operation_id
from session_state import initialize
from state_store import SessionCheckpoint, session_lock
from signal_outbox import DurableOutbox
from test_signal_outbox import snap

K=bytes(range(32)); SCOPE='fixture/scanner'

class LogicalTests(unittest.TestCase):
    def setUp(self):
        self.stack=ExitStack(); self.addCleanup(self.stack.close)
        self.base=Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        source=self.root('source'); initialize(source,123,'-100456')
        self.now=10000
        self.store,self.pin=FencedVault.create(self.base/'vault',SCOPE,K,source,clock=lambda:self.now)
        self.runner=self.root('runner'); self.lease,self.pin=self.store.claim(self.runner,self.pin,ttl_ms=1000)
        self.stop=threading.Event()
        self.stack.enter_context(session_lock(self.runner/'.scanner-session.lock'))
        self.session=MirroredSession(self.store,self.lease,self.runner,stop_requested=self.stop.is_set,request_stop=self.stop.set)
    def root(self,name):
        p=self.base/name; p.mkdir(); return p
    def head(self): return self.store.inspect()[0]
    def evidence(self): return self.store.recovery_evidence(self.head())
    def alert(self, dest='123'):
        state=self.session.alert.load(); f=dict(symbol='A-USDT',timeframe='1h',direction='LONG',price='12.3',rsi=4,detected_at=datetime.now(timezone.utc),detected_monotonic=time.monotonic(),volume_text='N/A',candle_time=0,candle_status='Live')
        r=new_record('long',f,['123','-100456']); r['destinations'][dest]['status']='in_flight'
        state['deliveries']={'A-USDT|1h':r}; self.session.alert.save(state)
        return r,{'chat_id':dest,'text':alert_text(r),'parse_mode':'HTML'}
    def raw_alert(self): return self.session.alert.verify()[1]
    def manual(self, ids=(9,10)):
        st=self.session.manual.load()
        for i in ids: st['manual']['records'][str(i)]=dict(message_id=i,album='fixture',ready_at=0,attempts=1,status='in_flight')
        self.session.manual.save(st)
        return {'chat_id':'-100456','from_chat_id':123,'message_ids':list(ids)}
    def reconcile(self):
        self.now+=1000; return self.store.reconcile_expired(self.head(),termination_reviewed=True)
    def test_generation_change_does_not_resend(self):
        r,p=self.alert(); fake=Mock(return_value={'message_id':7}); api=self.session.stable_api('alert',fake)
        api('sendMessage',p); st=self.raw_alert(); st['scan_priority']=[['B-USDT','1h']]; self.session.alert.save(st)
        with self.assertRaises(VaultError): api('sendMessage',p)
        fake.assert_called_once(); self.assertEqual(len(self.evidence()['journal']),1)
    def test_no_persisted_intent_no_transport(self):
        fake=Mock()
        with self.assertRaises(VaultError): self.session.stable_api('alert',fake)('sendMessage',{'chat_id':'123','text':'arbitrary'})
        fake.assert_not_called(); self.assertEqual(self.evidence()['journal'],{})
    def test_wrong_text_rejected(self):
        _,p=self.alert(); fake=Mock()
        with self.assertRaises(VaultError): self.session.stable_api('alert',fake)('sendMessage',{**p,'text':'changed'})
        fake.assert_not_called()
    def test_same_episode_two_destinations_distinct(self):
        _,p=self.alert(); fake=Mock(return_value={'message_id':7}); api=self.session.stable_api('alert',fake); api('sendMessage',p)
        st=self.raw_alert(); st['deliveries']['A-USDT|1h']['destinations']['-100456']['status']='in_flight'; self.session.alert.save(st)
        api('sendMessage',{**p,'chat_id':'-100456'}); self.assertEqual(fake.call_count,2); self.assertEqual(len(self.evidence()['journal']),2)
    def test_distinct_episode_not_suppressed(self):
        _,p=self.alert(); api=self.session.stable_api('alert',lambda *a:{'message_id':7}); api('sendMessage',p)
        _,p2=self.alert(); api('sendMessage',p2); self.assertEqual(len(self.evidence()['journal']),2)
    def test_reconcile_lost_alert_ack_then_new_epoch_no_replay(self):
        r,p=self.alert(); self.session.stable_api('alert',lambda *a:{'message_id':7})('sendMessage',p)
        op=next(iter(self.evidence()['journal'])); shutil.rmtree(self.runner); pin=self.reconcile()
        target=self.root('replacement'); lease,_=self.store.claim(target,pin); self.assertEqual(lease.epoch,2)
        cp=SessionCheckpoint(target/'alert_state.json'); state=cp.load(); self.assertEqual(state['deliveries']['A-USDT|1h']['destinations']['123'],{'status':'acknowledged','message_id':7})
        self.assertEqual(operation_id(SCOPE,{'kind':'alert','episode':episode(r),'key':'A-USDT|1h','destination':'123'}),op)
        self.assertIn(op,self.evidence()['journal'])
        with self.assertRaises(VaultError): self.store.begin(self.lease,'old','sendMessage',p)
        # Even if a buggy caller puts the same record back in flight, strict key remains blocked.
        with session_lock(target/'.scanner-session.lock'):
            s=MirroredSession(self.store,lease,target); state['deliveries']['A-USDT|1h']['destinations']['123']['status']='in_flight'; s.alert.save(state); fake=Mock()
            with self.assertRaises(VaultError): s.stable_api('alert',fake)('sendMessage',p)
            fake.assert_not_called()
    def test_reconcile_manual_full_receipts(self):
        p=self.manual(); self.session.stable_api('manual',lambda *a:[{'message_id':51},{'message_id':52}])('copyMessages',p)
        pin=self.reconcile(); target=self.root('replacement'); self.store.claim(target,pin)
        st=SessionCheckpoint(target/'manual_state.json').load()['manual']['records']; self.assertEqual([st[str(i)]['destination_id'] for i in (9,10)],[51,52])
    def test_manual_overlap_batch_rejected(self):
        p=self.manual(); fake=Mock(return_value=[{'message_id':51},{'message_id':52}]); api=self.session.stable_api('manual',fake); api('copyMessages',p)
        p2=self.manual((10,11))
        with self.assertRaises(VaultError): api('copyMessages',p2)
        fake.assert_called_once()
    def test_manual_wrong_source_rejected(self):
        p=self.manual(); fake=Mock()
        with self.assertRaises(VaultError): self.session.stable_api('manual',fake)('copyMessages',{**p,'from_chat_id':999})
        fake.assert_not_called()
    def test_manual_partial_blocks_retirement(self):
        p=self.manual()
        with self.assertRaises(VaultError): self.session.stable_api('manual',lambda *a:[{'message_id':51}])('copyMessages',p)
        pin=self.head()
        with self.assertRaises(VaultError): self.reconcile()
        self.assertEqual(self.head(),pin); self.assertTrue(self.evidence()['owned']); self.assertEqual(next(iter(self.evidence()['journal'].values()))['receipts'],[51])
    def test_lost_reply_blocks_retirement(self):
        _,p=self.alert(); fake=Mock(side_effect=TimeoutError())
        with self.assertRaises(TimeoutError): self.session.stable_api('alert',fake)('sendMessage',p)
        pin=self.head()
        with self.assertRaises(VaultError): self.reconcile()
        self.assertEqual(self.head(),pin); fake.assert_called_once()
    def test_unexposed_intent_blocks_retirement(self):
        _,p=self.alert(); fake=Mock()
        with patch.object(self.store,'gate',side_effect=OSError()),self.assertRaises(OSError): self.session.stable_api('alert',fake)('sendMessage',p)
        fake.assert_not_called()
        with self.assertRaises(VaultError): self.reconcile()
    def test_expired_reconciliation_requires_exact_pin_and_review(self):
        _,p=self.alert(); self.session.stable_api('alert',lambda *a:{'message_id':7})('sendMessage',p)
        with self.assertRaises(VaultError): self.store.reconcile_expired(self.head(),termination_reviewed=True)
        self.now+=1000
        with self.assertRaises(VaultError): self.store.reconcile_expired(self.pin,termination_reviewed=True)
        with self.assertRaises(VaultError): self.store.reconcile_expired(self.head())
    def test_conflicting_local_receipt_rolls_back_reconciliation(self):
        _,p=self.alert(); self.session.stable_api('alert',lambda *a:{'message_id':7})('sendMessage',p)
        st=self.raw_alert(); st['deliveries']['A-USDT|1h']['destinations']['123']={'status':'acknowledged','message_id':99}; self.session.alert.save(st); pin=self.head()
        with self.assertRaises(VaultError): self.reconcile()
        self.assertEqual(self.head(),pin)
    def test_missing_original_episode_blocks_reconciliation(self):
        _,p=self.alert(); self.session.stable_api('alert',lambda *a:{'message_id':7})('sendMessage',p)
        st=self.raw_alert(); st.pop('deliveries'); st['zones']={'A-USDT|1h':'long'}; self.session.alert.save(st)
        with self.assertRaises(VaultError): self.reconcile()
    def test_legacy_journal_blocks_strict_migration(self):
        _,p=self.alert(); ReferenceTransport(self.store,self.lease,lambda *a:{'message_id':7}).send('legacy','sendMessage',p); fake=Mock()
        with self.assertRaises(VaultError): self.session.stable_api('alert',fake)('sendMessage',p)
        fake.assert_not_called()
        with self.assertRaises(VaultError): self.reconcile()
    def test_edit_identity_ignores_changing_rendered_timing(self):
        _,p=self.alert(); api=self.session.stable_api('alert',lambda *a:{'message_id':7}); api('sendMessage',p)
        edit={**p,'message_id':7,'text':'timing one'}; api('editMessageText',edit)
        with self.assertRaises(VaultError): api('editMessageText',{**edit,'text':'timing two'})
        self.assertEqual(len(self.evidence()['journal']),2)
    def test_competing_logical_calls_only_one_transport(self):
        _,p=self.alert(); first=threading.Event(); done=threading.Event(); calls=[]
        def transport(*a): calls.append(a); first.set(); done.wait(3); return {'message_id':7}
        api=self.session.stable_api('alert',transport)
        with ThreadPoolExecutor(max_workers=2) as pool:
            a=pool.submit(api,'sendMessage',p); self.assertTrue(first.wait(3))
            b=pool.submit(api,'sendMessage',p)
            try:
                with self.assertRaises(VaultError): b.result(timeout=3)
            finally: done.set()
            a.result(timeout=3)
        self.assertEqual(len(calls),1)
    def test_manual_publisher_integration_strict(self):
        from manual_publisher import ManualPublisher
        from test_manual_publisher import update
        from test_baseline import s
        calls=[]
        def transport(method,payload): calls.append(method); return {'message_id':109 if method=='copyMessage' else 110}
        pub=ManualPublisher(self.runner/'manual_state.json',123,'-100456',self.session.stable_api('manual',transport),s.TelegramRejected,checkpoint=self.session.manual,clock=lambda:1000,stop_requested=self.stop.is_set)
        pub.ingest([update(text='fixture')]); self.assertTrue(pub.run_one()); self.assertEqual(calls,['copyMessage','sendMessage'])
        self.assertEqual({r['identity']['kind'] for r in self.evidence()['journal'].values()},{'manual','confirmation'})
        self.reconcile()
    def test_settled_alert_can_be_retired_after_zone_removal(self):
        _,p=self.alert(); self.session.stable_api('alert',lambda *a:{'message_id':7})('sendMessage',p)
        st=self.raw_alert(); st['deliveries']['A-USDT|1h']['destinations']['123']={'status':'acknowledged','message_id':7}; self.session.alert.save(st)
        self.assertIn('settled_anchor',next(iter(self.evidence()['journal'].values())))
        st.pop('deliveries'); st['zones']={'A-USDT|1h':'long'}; self.session.alert.save(st)
        pin=self.reconcile(); target=self.root('replacement'); self.store.claim(target,pin)
        self.assertEqual(SessionCheckpoint(target/'alert_state.json').load()['zones'],{'A-USDT|1h':'long'})
    def test_old_settled_receipt_never_mutates_new_episode(self):
        _,p=self.alert(); self.session.stable_api('alert',lambda *a:{'message_id':7})('sendMessage',p)
        st=self.raw_alert(); st['deliveries']['A-USDT|1h']['destinations']['123']={'status':'acknowledged','message_id':7}; self.session.alert.save(st)
        new,_=self.alert(); pin=self.reconcile(); target=self.root('replacement'); self.store.claim(target,pin)
        restored=SessionCheckpoint(target/'alert_state.json').load()['deliveries']['A-USDT|1h']; self.assertEqual(episode(restored),episode(new)); self.assertEqual(restored['destinations']['123']['status'],'uncertain')
    def test_legacy_path_cannot_bypass_logical_journal(self):
        _,p=self.alert(); self.session.stable_api('alert',lambda *a:{'message_id':7})('sendMessage',p)
        fake=Mock()
        with self.assertRaises(VaultError): ReferenceTransport(self.store,self.lease,fake).send('legacy','sendMessage',p)
        fake.assert_not_called()
    def test_clean_release_requires_mirrored_matching_receipts(self):
        # Separate fixture for quiescent release outside the held session lock.
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); source=base/'source'; source.mkdir(); initialize(source,123,'-100456'); store,pin=FencedVault.create(base/'vault',SCOPE,K,source,clock=lambda:10000)
            target=base/'runner'; target.mkdir(); lease,_=store.claim(target,pin)
            with session_lock(target/'.scanner-session.lock'):
                sess=MirroredSession(store,lease,target); st=sess.manual.load(); st['manual']['records']['9']=dict(message_id=9,album=None,ready_at=0,attempts=1,status='in_flight'); sess.manual.save(st)
                sess.stable_api('manual',lambda *a:{'message_id':77})('copyMessage',{'chat_id':'-100456','from_chat_id':123,'message_id':9})
            receipt,info=store.inspect()
            with self.assertRaises(VaultError): store.release(target,lease,receipt,reviewed_operations=list(info['journal']))
            with session_lock(target/'.scanner-session.lock'):
                sess=MirroredSession(store,lease,target); st=sess.manual.load(); st['manual']['records']['9'].update(status='acknowledged',destination_id=77); sess.manual.save(st)
            receipt,info=store.inspect(); store.release(target,lease,receipt,reviewed_operations=list(info['journal'])); self.assertFalse(store.inspect()[1]['owned'])
    def test_conflict_evidence_survives_later_record_removal(self):
        _,p=self.alert(); self.session.stable_api('alert',lambda *a:{'message_id':7})('sendMessage',p)
        st=self.raw_alert(); st['deliveries']['A-USDT|1h']['destinations']['123']={'status':'acknowledged','message_id':7}; self.session.alert.save(st)
        st['deliveries']['A-USDT|1h']['destinations']['123']['message_id']=99; self.session.alert.save(st)
        st.pop('deliveries'); self.session.alert.save(st); pin=self.head()
        self.assertIn('settlement_conflict',next(iter(self.evidence()['journal'].values())))
        with self.assertRaises(VaultError): self.reconcile()
        self.assertEqual(self.head(),pin)
    def test_lost_ack_commit_response_reconciled_without_transport(self):
        _,p=self.alert(); fake=Mock(return_value={'message_id':77}); ack=self.store.acknowledge
        def lost(*a): ack(*a); raise TimeoutError('fixture')
        with patch.object(self.store,'acknowledge',side_effect=lost),self.assertRaises(TimeoutError): self.session.stable_api('alert',fake)('sendMessage',p)
        fake.assert_called_once(); self.reconcile()
        self.assertEqual(self.evidence()['checkpoints']['alert_state.json']['deliveries']['A-USDT|1h']['destinations']['123']['message_id'],77)
    def test_process_exit_after_independent_receipt_then_workspace_loss(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); source=base/'source'; source.mkdir(); initialize(source,123,'-100456'); now=10000
            store,pin=FencedVault.create(base/'vault',SCOPE,K,source,clock=lambda:now); target=base/'runner'; target.mkdir(); lease,_=store.claim(target,pin,ttl_ms=1000)
            code="""import os,sys
from pathlib import Path
from fenced_vault import FencedVault,Lease
from fenced_session import MirroredSession
from state_store import session_lock
root=Path(sys.argv[2]); store=FencedVault(sys.argv[1],'fixture/scanner',bytes(range(32)),clock=lambda:10000)
with session_lock(root/'.scanner-session.lock'):
 s=MirroredSession(store,Lease(1,sys.argv[3]),root); st=s.manual.load(); st['manual']['records']['9']=dict(message_id=9,album=None,ready_at=0,attempts=1,status='in_flight'); s.manual.save(st)
 s.stable_api('manual',lambda *a:{'message_id':87})('copyMessage',{'chat_id':'-100456','from_chat_id':123,'message_id':9})
 os._exit(89)
"""
            proc=subprocess.run([sys.executable,'-c',code,str(base/'vault'),str(target),lease.token],timeout=15,capture_output=True)
            self.assertEqual(proc.returncode,89,proc.stderr); shutil.rmtree(target); now+=1000
            receipt=store.reconcile_expired(store.inspect()[0],termination_reviewed=True); new=base/'new'; new.mkdir(); store.claim(new,receipt)
            self.assertEqual(SessionCheckpoint(new/'manual_state.json').load()['manual']['records']['9']['destination_id'],87)
    def test_scanner_strict_independent_dispatch(self):
        from test_baseline import s
        from test_delivery_state import item
        from recovery_policy import FreshnessPolicy
        from monitoring import SessionMetrics
        st=self.session.alert.load(); out=DurableOutbox(self.session.alert,st); first=threading.Event(); last=threading.Event(); observed=[]; calls=[]
        def transport(method,payload):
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
            stack.enter_context(patch.object(s,'telegram_api_request',side_effect=self.session.stable_api('alert',transport)))
            report=s.scan_cycle(st)
        self.assertEqual(observed,[True,True]); self.assertEqual(report.dispatch_counts,{'sent':1,'neutral':1}); self.assertEqual(calls,['sendMessage','sendMessage','editMessageText','editMessageText'])
        self.assertEqual(len(self.evidence()['journal']),4)

if __name__=='__main__': unittest.main()
