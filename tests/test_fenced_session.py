"""F.3.2 reference integration and regression tests; no real transport."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from disaster_recovery import VaultError
from fenced_vault import FencedVault, ReferenceTransport
from fenced_session import MirroredSession
from session_state import initialize
from state_store import SessionCheckpoint, session_lock
from signal_outbox import DurableOutbox, KEY
from test_signal_outbox import snap

K=bytes(range(32)); SCOPE='fixture/scanner'
P={'chat_id':'123','text':'fixture'}

class MirroredTests(unittest.TestCase):
    def setUp(self):
        self.stack=ExitStack(); self.addCleanup(self.stack.close)
        self.root=Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.source=self.root/'source'; self.source.mkdir(); initialize(self.source,123,'-100456')
        self.now=10000; self.store,r=FencedVault.create(self.root/'vault.sqlite',SCOPE,K,self.source,clock=lambda:self.now)
        self.runner=self.root/'runner'; self.runner.mkdir(); self.lease,self.r2=self.store.claim(self.runner,r,ttl_ms=1000)
        self.stop=threading.Event(); self.lock=self.stack.enter_context(session_lock(self.runner/'.scanner-session.lock'))
        self.session=MirroredSession(self.store,self.lease,self.runner,stop_requested=self.stop.is_set,request_stop=self.stop.set)
    def head(self): return self.store.inspect()[0]
    def evidence(self): return self.store.recovery_evidence(self.head())
    def outbox(self):
        st=self.session.alert.load(); return DurableOutbox(self.session.alert,st),st
    def test_renew_expiry_during_encoding_rejected(self):
        before=self.head(); enc=self.store._encode
        def slow(*args):
            result=enc(*args); self.now+=1000; return result
        with patch.object(self.store,'_encode',side_effect=slow),self.assertRaises(VaultError): self.store.renew(self.lease,ttl_ms=2000)
        self.assertEqual(self.head(),before); self.assertTrue(self.store.inspect()[1]['owned'])
    def test_release_expiry_during_encoding_rejected(self):
        # Use a separate quiescent workspace because the adapter holds its session lock.
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); source=root/'source'; source.mkdir(); initialize(source,123,'-100456'); self.now=10000
            store,r=FencedVault.create(root/'store',SCOPE,K,source,clock=lambda:self.now)
            target=root/'runner'; target.mkdir(); lease,pin=store.claim(target,r,ttl_ms=1000); enc=store._encode
            def slow(*args):
                result=enc(*args); self.now+=1000; return result
            with patch.object(store,'_encode',side_effect=slow),self.assertRaises(VaultError): store.release(target,lease,pin,reviewed_operations=[])
            self.assertEqual(store.inspect()[0],pin); self.assertTrue(store.inspect()[1]['owned'])
    def test_gate_expiry_during_encoding_no_exposure(self):
        self.store.begin(self.lease,'op','sendMessage',P); before=self.head(); enc=self.store._encode
        def slow(*args):
            result=enc(*args); self.now+=1000; return result
        with patch.object(self.store,'_encode',side_effect=slow),self.assertRaises(VaultError): self.store.gate(self.lease,'op','sendMessage',P)
        self.assertEqual(self.head(),before); self.assertEqual(self.evidence()['journal']['op']['status'],'intent')
    def test_accepted_outbox_mirrored_before_return(self):
        out,_=self.outbox(); out.enqueue(snap())
        self.assertEqual(self.evidence()['checkpoints']['alert_state.json'][KEY]['items'][0]['snapshot']['symbol'],'A-USDT')
    def test_both_checkpoints_mirrored_concurrently(self):
        out,_=self.outbox(); manual=self.session.manual.load(); manual['manual']['cooldown_until']=1234
        with ThreadPoolExecutor(max_workers=2) as pool:
            a=pool.submit(out.enqueue,snap()); b=pool.submit(self.session.manual.save,manual); a.result(); b.result()
        st=self.evidence()['checkpoints']; self.assertEqual(len(st['alert_state.json'][KEY]['items']),1); self.assertEqual(st['manual_state.json']['manual']['cooldown_until'],1234)
    def test_failed_mirror_never_accepts_or_sends(self):
        out,_=self.outbox(); fake=Mock()
        with patch.object(self.store,'mirror_checkpoint',side_effect=OSError('fixture')),self.assertRaises(OSError): out.enqueue(snap())
        self.assertTrue(self.stop.is_set()); self.assertTrue(self.session.failed)
        with self.assertRaises(VaultError): self.session.api('alert',fake)('sendMessage',P)
        fake.assert_not_called(); self.assertNotIn(KEY,self.evidence()['checkpoints']['alert_state.json'])
    def test_lost_mirror_response_preserves_committed_state_no_traffic(self):
        out,_=self.outbox(); original=self.store.mirror_checkpoint; fake=Mock()
        def lost(*a): original(*a); raise TimeoutError('fixture')
        with patch.object(self.store,'mirror_checkpoint',side_effect=lost),self.assertRaises(TimeoutError): out.enqueue(snap())
        self.assertEqual(len(self.evidence()['checkpoints']['alert_state.json'][KEY]['items']),1)
        self.assertTrue(self.session.failed)
        with self.assertRaises(VaultError): self.session.api('alert',fake)('sendMessage',P)
        fake.assert_not_called()
    def test_stale_predecessor_rejected(self):
        old=self.store.checkpoint_anchors(self.lease,self.runner); out,_=self.outbox(); out.enqueue(snap()); pin=self.head()
        with self.assertRaises(VaultError): self.store.mirror_checkpoint(self.runner,self.lease,old)
        self.assertEqual(self.head(),pin)
    def test_direct_unmirrored_write_blocks_session(self):
        cp=SessionCheckpoint(self.runner/'alert_state.json'); st=cp.load(); st['zones']['X|1h']='long'; cp.save(st)
        with self.assertRaises(ValueError): self.session.alert.load()
        self.assertTrue(self.stop.is_set())
    def test_stable_operation_dedup(self):
        fake=Mock(return_value={'message_id':7}); api=self.session.api('alert',fake)
        api('sendMessage',P)
        with self.assertRaises(VaultError): api('sendMessage',P)
        fake.assert_called_once(); self.assertEqual(len(self.evidence()['journal']),1)
    def test_stop_during_gate_prevents_transport(self):
        fake=Mock(); gate=self.store.gate
        def stop(*a): result=gate(*a); self.stop.set(); return result
        with patch.object(self.store,'gate',side_effect=stop),self.assertRaises(VaultError): self.session.api('alert',fake)('sendMessage',P)
        fake.assert_not_called(); self.assertEqual(next(iter(self.evidence()['journal'].values()))['status'],'exposed')
    def test_unknown_method_no_fallback(self):
        fake=Mock()
        with self.assertRaises(VaultError): self.session.api('alert',fake)('getUpdates',{})
        fake.assert_not_called(); self.assertTrue(self.stop.is_set())
    def test_recovery_evidence_survives_workspace_loss(self):
        out,_=self.outbox(); out.enqueue(snap()); self.session.api('alert',lambda *a:{'message_id':8})('sendMessage',P)
        pin=self.head(); shutil.rmtree(self.runner); st=self.store.recovery_evidence(pin)
        self.assertEqual(len(st['checkpoints']['alert_state.json'][KEY]['items']),1)
        self.assertEqual(next(iter(st['journal'].values()))['receipts'],[8]); self.assertTrue(st['owned'])
        self.assertFalse(self.runner.exists())
        with self.assertRaises(VaultError): self.store.recovery_evidence(self.r2)
    def test_expired_empty_epoch_explicit_retirement(self):
        out,_=self.outbox(); out.enqueue(snap()); pin=self.head(); self.now+=1000
        with self.assertRaises(VaultError): self.store.retire_unexposed(pin)
        new=self.store.retire_unexposed(pin,termination_reviewed=True)
        target=self.root/'new'; target.mkdir(); lease,_=self.store.claim(target,new)
        self.assertEqual(lease.epoch,2); self.assertEqual(len(SessionCheckpoint(target/'alert_state.json').load()[KEY]['items']),1)
        with self.assertRaises(VaultError): self.store.begin(self.lease,'old','sendMessage',P)
    def test_retire_active_or_any_intent_rejected(self):
        with self.assertRaises(VaultError): self.store.retire_unexposed(self.head(),termination_reviewed=True)
        self.store.begin(self.lease,'op','sendMessage',P); self.now+=1000
        with self.assertRaises(VaultError): self.store.retire_unexposed(self.head(),termination_reviewed=True)
    def test_manual_publisher_with_mirror_and_guard(self):
        from manual_publisher import ManualPublisher
        from test_manual_publisher import update
        from test_baseline import s
        calls=[]
        def transport(method,payload):
            calls.append(method)
            st=self.evidence()['checkpoints']['manual_state.json']['manual']['records']['9']
            self.assertEqual(st['status'],'in_flight' if method=='copyMessage' else 'acknowledged')
            return {'message_id':109 if method=='copyMessage' else 110}
        pub=ManualPublisher(self.runner/'manual_state.json',123,'-100456',self.session.api('manual',transport),s.TelegramRejected,checkpoint=self.session.manual,clock=lambda:1000,stop_requested=self.stop.is_set)
        pub.ingest([update(text='fixture')]); self.assertTrue(pub.run_one())
        self.assertEqual(calls,['copyMessage','sendMessage']); self.assertEqual(self.evidence()['checkpoints']['manual_state.json']['manual']['records']['9']['destination_id'],109)
    def test_scanner_mirror_preserves_independent_dispatch(self):
        from test_baseline import s
        from test_delivery_state import item
        from recovery_policy import FreshnessPolicy
        from monitoring import SessionMetrics
        out,st=self.outbox(); first=threading.Event(); last=threading.Event(); observed=[]; calls=[]
        def transport(method,payload):
            calls.append(method)
            if not first.is_set():
                proof=self.evidence(); record=proof['checkpoints']['alert_state.json']['deliveries']['A-USDT|1h']
                self.assertEqual(record['destinations']['123']['status'],'in_flight')
                self.assertTrue(any(x['status']=='exposed' for x in proof['journal'].values()))
                first.set(); observed.append(last.wait(3))
            return {'message_id':payload['message_id'] if method=='editMessageText' else len(calls)}
        def scan(symbol,tf):
            if symbol=='B-USDT': observed.append(first.wait(3)); last.set()
            return item(symbol=symbol,rsi=4 if symbol=='A-USDT' else 50)
        with ExitStack() as stack:
            for name,value in {'STATE_FILE':self.runner/'alert_state.json','_alert_checkpoint':self.session.alert,'_signal_outbox':out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':self.stop,'_telegram_stop_event':self.stop,'_session_deadline':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','MAX_WORKERS':1,'_metrics':SessionMetrics()}.items(): stack.enter_context(patch.object(s,name,value))
            stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=['A-USDT','B-USDT']))
            stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))
            stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=scan))
            stack.enter_context(patch.object(s,'telegram_api_request',side_effect=self.session.api('alert',transport)))
            report=s.scan_cycle(st)
        self.assertEqual(report.coverage,100); self.assertEqual(report.dispatch_counts,{'sent':1,'neutral':1})
        self.assertEqual(observed,[True,True]); self.assertEqual(calls,['sendMessage','sendMessage','editMessageText','editMessageText'])
        self.assertTrue(all(x['status']=='acknowledged' for x in self.evidence()['journal'].values()))

    def test_edit_unacknowledged_target_blocked(self):
        fake=Mock()
        with self.assertRaises(VaultError): self.session.api('alert',fake)('editMessageText',{**P,'message_id':11})
        fake.assert_not_called(); self.assertEqual(self.evidence()['journal'],{})
    def test_edit_wrong_destination_blocked(self):
        self.session.api('alert',lambda *a:{'message_id':11})('sendMessage',P); fake=Mock()
        with self.assertRaises(VaultError): self.session.api('alert',fake)('editMessageText',{**P,'chat_id':'999','message_id':11})
        fake.assert_not_called()
    def test_edit_wrong_receipt_preserved_as_uncertain(self):
        api=self.session.api('alert',lambda *a:{'message_id':11}); api('sendMessage',P)
        with self.assertRaises(VaultError): api('editMessageText',{**P,'message_id':12})
        self.assertEqual(len(self.evidence()['journal']),1)
        # Independent reference guard can record a malformed edit receipt as evidence.
        guard=ReferenceTransport(self.store,self.lease,lambda *a:{'message_id':99})
        with self.assertRaises(VaultError): guard.send('edit','editMessageText',{**P,'message_id':11})
        self.assertEqual(self.evidence()['journal']['edit']['status'],'uncertain')
        self.assertEqual(self.evidence()['journal']['edit']['receipts'],[99])

    def test_begin_expiry_during_encoding_no_intent(self):
        before=self.head(); enc=self.store._encode
        def slow(*args):
            result=enc(*args); self.now+=1000; return result
        with patch.object(self.store,'_encode',side_effect=slow),self.assertRaises(VaultError): self.store.begin(self.lease,'op','sendMessage',P)
        self.assertEqual(self.head(),before); self.assertEqual(self.evidence()['journal'],{})
    def test_mirror_expiry_before_commit_not_accepted(self):
        out,_=self.outbox(); pin=self.head(); enc=self.store._encode
        def slow(*args):
            result=enc(*args); self.now+=1000; return result
        with patch.object(self.store,'_encode',side_effect=slow),self.assertRaises(VaultError): out.enqueue(snap())
        self.assertTrue(self.stop.is_set()); self.assertEqual(self.head(),pin)
        self.assertNotIn(KEY,self.evidence()['checkpoints']['alert_state.json'])
    def test_lost_ack_response_poisoned_adapter_preserves_receipt(self):
        ack=self.store.acknowledge; fake=Mock(return_value={'message_id':88}); api=self.session.api('alert',fake)
        def lost(*args): ack(*args); raise TimeoutError('fixture')
        with patch.object(self.store,'acknowledge',side_effect=lost),self.assertRaises(TimeoutError): api('sendMessage',P)
        self.assertTrue(self.stop.is_set()); self.assertEqual(next(iter(self.evidence()['journal'].values()))['receipts'],[88])
        with self.assertRaises(VaultError): api('sendMessage',P)
        fake.assert_called_once()
    def test_ack_preserved_even_when_concurrent_mirror_failed(self):
        out,_=self.outbox()
        def transport(*args):
            with patch.object(self.store,'mirror_checkpoint',side_effect=OSError('fixture')),self.assertRaises(OSError): out.enqueue(snap())
            return {'message_id':88}
        self.session.api('alert',transport)('sendMessage',P)
        self.assertTrue(self.stop.is_set()); self.assertEqual(next(iter(self.evidence()['journal'].values()))['receipts'],[88])
    def test_retire_acknowledged_epoch_requires_reconciliation(self):
        self.session.api('alert',lambda *a:{'message_id':88})('sendMessage',P); self.now+=1000
        with self.assertRaises(VaultError): self.store.retire_unexposed(self.head(),termination_reviewed=True)
        self.assertTrue(self.store.inspect()[1]['owned'])
    def test_process_exit_after_mirror_survives_workspace_loss(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); source=root/'source'; source.mkdir(); initialize(source,123,'-100456')
            store,r=FencedVault.create(root/'store',SCOPE,K,source,clock=lambda:10000)
            target=root/'runner'; target.mkdir(); lease,_=store.claim(target,r,ttl_ms=1000)
            code="""import os,sys,time
from pathlib import Path
from datetime import datetime,timezone
from fenced_vault import FencedVault,Lease
from fenced_session import MirroredSession
from signal_outbox import DurableOutbox
from state_store import session_lock
root=Path(sys.argv[2]); store=FencedVault(sys.argv[1],'fixture/scanner',bytes(range(32)),clock=lambda:10000)
with session_lock(root/'.scanner-session.lock'):
 s=MirroredSession(store,Lease(1,sys.argv[3]),root); out=DurableOutbox(s.alert,s.alert.load())
 out.enqueue(dict(symbol='A-USDT',timeframe='1h',rsi=4,signal_price='12',detected_at=datetime.now(timezone.utc).isoformat(),detected_monotonic=time.monotonic(),candle_time=0,candle_status='Live',volume_text='N/A'))
 os._exit(87)
"""
            proc=subprocess.run([sys.executable,'-c',code,str(root/'store'),str(target),lease.token],timeout=15,capture_output=True)
            self.assertEqual(proc.returncode,87,proc.stderr); shutil.rmtree(target)
            evidence=store.recovery_evidence(store.inspect()[0]); self.assertTrue(evidence['owned']); self.assertEqual(len(evidence['checkpoints']['alert_state.json'][KEY]['items']),1)

if __name__=='__main__': unittest.main()
