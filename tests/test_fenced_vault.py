"""F.3 independent workspaces, transaction contention and guarded fake sends."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import hashlib
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from cryptography.exceptions import InvalidTag
from disaster_recovery import Receipt, VaultError
from fenced_vault import FencedVault, Lease, ReferenceTransport
from session_state import initialize
from state_store import SessionCheckpoint, session_lock
from signal_outbox import DurableOutbox, KEY
from test_signal_outbox import snap

K=bytes(range(32)); SCOPE='fixture/scanner'
PAYLOAD={'chat_id':'123','text':'synthetic F3 message'}

class FencedTests(unittest.TestCase):
    def setUp(self):
        self.base=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.initial=self.root('initial'); initialize(self.initial,123,'-100456')
        self.path=self.base/'store.sqlite'; self.now=10000
        self.store,self.r1=FencedVault.create(self.path,SCOPE,K,self.initial,clock=lambda:self.now)
    def root(self,name):
        p=self.base/name; p.mkdir(); return p
    def claim(self):
        self.runner=self.root('runner'); self.lease,self.r2=self.store.claim(self.runner,self.r1,ttl_ms=1000)
        return self.lease
    def head(self): return self.store.inspect()[0]
    def journal(self): return self.store.inspect()[1]['journal']
    def send(self,operation='op1',method='sendMessage',payload=PAYLOAD,result=None):
        fake=Mock(return_value={'message_id':11} if result is None else result)
        self.assertEqual(ReferenceTransport(self.store,self.lease,fake).send(operation,method,payload),fake.return_value)
        fake.assert_called_once(); return fake
    def test_create_is_explicit_and_private(self):
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
        self.assertEqual(self.store.inspect(self.r1)[1]['owned'],False)
        with self.assertRaises(FileExistsError): FencedVault.create(self.path,SCOPE,K,self.initial)
    def test_wrong_key(self):
        with self.assertRaises(InvalidTag): FencedVault(self.path,SCOPE,b'x'*32).inspect()
    def test_wrong_scope(self):
        with self.assertRaises(InvalidTag): FencedVault(self.path,'fixture/other',K).inspect()
    def test_missing_store_no_reset(self):
        self.path.unlink()
        with self.assertRaises(FileNotFoundError): self.store.inspect()
        self.assertFalse(self.path.exists())
    def test_old_head_refused(self):
        self.claim()
        with self.assertRaises(VaultError): self.store.inspect(self.r1)
        with self.assertRaises(VaultError): self.store.claim(self.root('other'),self.r1)
    def test_claim_restores_exact_checkpoint(self):
        self.claim()
        self.assertEqual(SessionCheckpoint(self.runner/'alert_state.json').load(),{'zones':{}})
        self.assertTrue(self.store.inspect()[1]['owned'])
        self.assertNotIn('token',self.store.inspect()[1])
    def test_nonempty_target_no_claim(self):
        with self.assertRaises(VaultError): self.store.claim(self.initial,self.r1)
        self.assertEqual(self.head(),self.r1)
    def test_simultaneous_claims_one_winner(self):
        roots=[self.root('a'),self.root('b')]; barrier=threading.Barrier(2)
        def f(root):
            peer=FencedVault(self.path,SCOPE,K,clock=lambda:self.now); barrier.wait(3)
            try: return peer.claim(root,self.r1)
            except VaultError: return None
        with ThreadPoolExecutor(max_workers=2) as ex: results=list(ex.map(f,roots))
        self.assertEqual(sum(x is not None for x in results),1)
    def test_expiry_never_transfers_ownership(self):
        self.claim(); self.now+=1000
        with self.assertRaises(VaultError): self.store.claim(self.root('other'),self.head())
        fake=Mock()
        with self.assertRaises(VaultError): ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
        fake.assert_not_called()
    def test_renew_before_expiry(self):
        self.claim(); self.now+=900; self.store.renew(self.lease,ttl_ms=2000); self.now+=100
        self.send()
    def test_renew_expired_rejected(self):
        self.claim(); self.now+=1000
        with self.assertRaises(VaultError): self.store.renew(self.lease)
    def test_clock_regression_refused(self):
        self.claim(); self.now-=1
        with self.assertRaises(VaultError): self.store.begin(self.lease,'op','sendMessage',PAYLOAD)
        self.assertEqual(self.journal(),{})
    def test_wrong_token_rejected(self):
        self.claim(); fake=Mock()
        with self.assertRaises(VaultError): ReferenceTransport(self.store,Lease(self.lease.epoch,'0'*64),fake).send('op','sendMessage',PAYLOAD)
        fake.assert_not_called()
    def test_intent_and_exposure_durable_before_transport(self):
        self.claim()
        def fake(method,payload):
            row=self.journal()['op']; self.assertEqual(row['status'],'exposed'); self.assertEqual(row['payload'],PAYLOAD)
            return {'message_id':22}
        ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
        self.assertEqual(self.journal()['op']['receipts'],[22]); self.assertEqual(self.journal()['op']['status'],'acknowledged')
    def test_duplicate_operation_never_sends_again(self):
        self.claim(); self.send(); fake=Mock()
        with self.assertRaises(VaultError): ReferenceTransport(self.store,self.lease,fake).send('op1','sendMessage',PAYLOAD)
        fake.assert_not_called()
    def test_gate_cannot_be_reused(self):
        self.claim(); self.store.begin(self.lease,'op','sendMessage',PAYLOAD); self.store.gate(self.lease,'op','sendMessage',PAYLOAD)
        with self.assertRaises(VaultError): self.store.gate(self.lease,'op','sendMessage',PAYLOAD)
    def test_gate_requires_exact_payload(self):
        self.claim(); self.store.begin(self.lease,'op','sendMessage',PAYLOAD)
        with self.assertRaises(VaultError): self.store.gate(self.lease,'op','sendMessage',{**PAYLOAD,'text':'changed'})
        self.assertEqual(self.journal()['op']['status'],'intent')
    def test_expiry_between_begin_and_gate_no_send(self):
        self.claim(); begin=self.store.begin; fake=Mock()
        def expire(*a):
            result=begin(*a); self.now+=1000; return result
        with patch.object(self.store,'begin',side_effect=expire),self.assertRaises(VaultError): ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
        fake.assert_not_called(); self.assertEqual(self.journal()['op']['status'],'intent')
    def test_late_receipt_after_expiry_retained(self):
        self.claim()
        def fake(*a): self.now+=1000; return {'message_id':19}
        ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
        self.assertEqual(self.journal()['op']['receipts'],[19])
        with self.assertRaises(VaultError): self.store.claim(self.root('other'),self.head())
    def test_lost_transport_response_never_retried(self):
        self.claim(); fake=Mock(side_effect=TimeoutError())
        with self.assertRaises(TimeoutError): ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
        with self.assertRaises(VaultError): ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
        fake.assert_called_once(); self.assertEqual(self.journal()['op']['status'],'exposed')
    def test_receipt_save_failure_stays_unresolved(self):
        self.claim(); fake=Mock(return_value={'message_id':11})
        with patch.object(self.store,'acknowledge',side_effect=OSError()),self.assertRaises(OSError): ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
        fake.assert_called_once(); self.assertEqual(self.journal()['op']['status'],'exposed')
        with self.assertRaises(VaultError): self.store.release(self.runner,self.lease,self.head(),reviewed_operations=['op'])
    def test_intent_save_failure_no_transport(self):
        self.claim(); fake=Mock()
        with patch.object(self.store,'begin',side_effect=OSError()),self.assertRaises(OSError): ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
        fake.assert_not_called(); self.assertEqual(self.journal(),{})
    def test_manual_copy_receipts(self):
        self.claim(); self.send('manual','copyMessage',{'chat_id':'-100456','from_chat_id':123,'message_id':9})
        self.assertEqual(self.journal()['manual']['receipts'],[11])
    def test_manual_album_receipts(self):
        self.claim(); self.send('album','copyMessages',{'chat_id':'-100456','from_chat_id':123,'message_ids':[9,10]},[{'message_id':11},{'message_id':12}])
        self.assertEqual(self.journal()['album']['receipts'],[11,12])
    def test_partial_album_result_remains_unresolved(self):
        self.claim(); fake=Mock(return_value=[{'message_id':11}])
        with self.assertRaises(VaultError): ReferenceTransport(self.store,self.lease,fake).send('album','copyMessages',{'chat_id':'-100456','from_chat_id':123,'message_ids':[9,10]})
        self.assertEqual(self.journal()['album']['status'],'uncertain')
        self.assertEqual(self.journal()['album']['receipts'],[11])
    def test_bad_receipt_not_acknowledged(self):
        self.claim(); fake=Mock(return_value={'message_id':True})
        with self.assertRaises(VaultError): ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
        self.assertEqual(self.journal()['op']['status'],'uncertain')
    def test_encrypted_payload_and_owner(self):
        self.claim(); self.send()
        content=self.path.read_bytes(); self.assertNotIn(PAYLOAD['text'].encode(),content); self.assertNotIn(self.lease.token.encode(),content)
    def test_tampered_head_even_rehashed(self):
        self.claim()
        with sqlite3.connect(self.path) as db:
            blob=bytearray(db.execute('SELECT blob FROM fenced_head').fetchone()[0]); blob[-1]^=1
            db.execute('UPDATE fenced_head SET blob=?,sha=?',(bytes(blob),hashlib.sha256(blob).hexdigest()))
        with self.assertRaises(InvalidTag): self.store.inspect()
    def test_unreviewed_release_rejected(self):
        self.claim(); self.send()
        with self.assertRaises(VaultError): self.store.release(self.runner,self.lease,self.head(),reviewed_operations=[])
    def test_active_workspace_lock_blocks_release(self):
        self.claim()
        with session_lock(self.runner/'.scanner-session.lock'),self.assertRaises(ValueError): self.store.release(self.runner,self.lease,self.head(),reviewed_operations=[])
    def test_clean_release_and_new_epoch_preserves_queue_and_journal(self):
        self.claim(); self.send()
        cp=SessionCheckpoint(self.runner/'alert_state.json'); st=cp.load(); out=DurableOutbox(cp,st); out.enqueue(snap())
        receipt=self.store.release(self.runner,self.lease,self.head(),reviewed_operations=['op1'])
        shutil.rmtree(self.runner); new=self.root('replacement'); lease,_=self.store.claim(new,receipt)
        self.assertEqual(lease.epoch,2); self.assertEqual(len(SessionCheckpoint(new/'alert_state.json').load()[KEY]['items']),1)
        self.assertEqual(self.journal()['op1']['receipts'],[11])
        with self.assertRaises(VaultError): self.store.begin(self.lease,'old','sendMessage',PAYLOAD)
    def test_snapshot_rollback_rejected(self):
        self.claim(); cp=SessionCheckpoint(self.runner/'alert_state.json'); st=cp.load(); st['zones']['A|1h']='long'; cp.save(st)
        receipt=self.store.release(self.runner,self.lease,self.head(),reviewed_operations=[])
        new=self.root('replacement'); lease,_=self.store.claim(new,receipt)
        with self.assertRaises(VaultError): self.store.release(self.initial,lease,self.head(),reviewed_operations=[])
    def test_recovery_after_destroyed_owned_workspace_is_inspection_only(self):
        self.claim(); self.send(); pinned=self.head(); shutil.rmtree(self.runner)
        peer=FencedVault(self.path,SCOPE,K,clock=lambda:self.now)
        self.assertEqual(peer.inspect(pinned)[1]['journal']['op1']['receipts'],[11])
        with self.assertRaises(VaultError): peer.claim(self.root('replacement'),pinned)
    def test_journal_capacity_no_eviction(self):
        self.claim(); self.send()
        with patch('fenced_vault.MAX_JOURNAL',1),self.assertRaises(VaultError): self.store.begin(self.lease,'new','sendMessage',PAYLOAD)
        self.assertEqual(list(self.journal()),['op1'])
    def test_two_concurrent_gate_attempts_only_one_exposed(self):
        self.claim(); self.store.begin(self.lease,'op','sendMessage',PAYLOAD); barrier=threading.Barrier(2)
        def f(_):
            barrier.wait(3)
            try: self.store.gate(self.lease,'op','sendMessage',PAYLOAD); return True
            except VaultError: return False
        with ThreadPoolExecutor(max_workers=2) as ex: self.assertEqual(sum(ex.map(f,range(2))),1)
    def test_process_death_after_exposure_preserves_intent(self):
        self.claim()
        code='import os,sys; from fenced_vault import FencedVault,Lease; v=FencedVault(sys.argv[1],"fixture/scanner",bytes(range(32)),clock=lambda:10000); l=Lease(1,sys.argv[2]); p={"chat_id":"123","text":"synthetic F3 message"}; v.begin(l,"crash","sendMessage",p); v.gate(l,"crash","sendMessage",p); os._exit(81)'
        p=subprocess.run([sys.executable,'-c',code,str(self.path),self.lease.token],timeout=15,capture_output=True)
        self.assertEqual(p.returncode,81,p.stderr); shutil.rmtree(self.runner)
        self.assertEqual(self.journal()['crash']['status'],'exposed')
        with self.assertRaises(VaultError): self.store.claim(self.root('replacement'),self.head())
    def test_process_death_after_ack_preserves_receipt(self):
        self.claim()
        code='import os,sys; from fenced_vault import FencedVault,Lease,ReferenceTransport; v=FencedVault(sys.argv[1],"fixture/scanner",bytes(range(32)),clock=lambda:10000); l=Lease(1,sys.argv[2]); ReferenceTransport(v,l,lambda *a:{"message_id":87}).send("crash","sendMessage",{"chat_id":"123","text":"synthetic F3 message"}); os._exit(82)'
        p=subprocess.run([sys.executable,'-c',code,str(self.path),self.lease.token],timeout=15,capture_output=True)
        self.assertEqual(p.returncode,82,p.stderr); shutil.rmtree(self.runner)
        self.assertEqual(self.journal()['crash']['receipts'],[87])
    def test_two_independent_transport_operations_can_overlap(self):
        self.claim(); barrier=threading.Barrier(2)
        def fake(*a): barrier.wait(3); return {'message_id':11}
        def f(op): return ReferenceTransport(self.store,self.lease,fake).send(op,'sendMessage',PAYLOAD)
        with ThreadPoolExecutor(max_workers=2) as ex: self.assertEqual(list(ex.map(f,['a','b'])),[{'message_id':11}]*2)
        self.assertTrue(all(r['status']=='acknowledged' for r in self.journal().values()))

    def test_independent_process_claims_one_winner(self):
        a,b=self.root('process-a'),self.root('process-b')
        code='import sys; from fenced_vault import FencedVault; from disaster_recovery import Receipt,VaultError; v=FencedVault(sys.argv[1],"fixture/scanner",bytes(range(32)),clock=lambda:10000)\ntry: v.claim(sys.argv[2],Receipt(1,sys.argv[3]))\nexcept VaultError: sys.exit(83)'
        ps=[subprocess.Popen([sys.executable,'-c',code,str(self.path),str(root),self.r1.sha256],stdout=subprocess.PIPE,stderr=subprocess.PIPE) for root in (a,b)]
        try:
            for p in ps: p.communicate(timeout=15)
            self.assertEqual(sorted(p.returncode for p in ps),[0,83])
        finally:
            for p in ps:
                if p.poll() is None: p.kill(); p.communicate()
    def test_reject_unsupported_payload_before_commit(self):
        self.claim(); fake=Mock()
        with self.assertRaises(VaultError): ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',{**PAYLOAD,'extra':{'token':'fixture'}})
        fake.assert_not_called(); self.assertEqual(self.journal(),{})
    def test_release_wrong_workspace_refused(self):
        self.claim()
        with self.assertRaises(VaultError): self.store.release(self.initial,self.lease,self.head(),reviewed_operations=[])
    def test_scanner_independent_dispatch_with_reference_transport(self):
        from contextlib import ExitStack
        from test_baseline import s
        from test_delivery_state import item
        from recovery_policy import FreshnessPolicy
        from monitoring import SessionMetrics
        self.claim(); cp=SessionCheckpoint(self.runner/'alert_state.json'); state=cp.load(); out=DurableOutbox(cp,state)
        started=threading.Event(); scanned=threading.Event(); observed=[]; calls=[]
        def fake(method,payload):
            if not started.is_set():
                self.assertEqual(self.journal()['send-1']['status'],'exposed')
                started.set(); observed.append(scanned.wait(3))
            return {'message_id':len(calls)}
        guard=ReferenceTransport(self.store,self.lease,fake)
        def api(method,payload):
            if method=='editMessageText': return {} # not covered by reference journal
            calls.append(method); return guard.send('send-'+str(len(calls)),method,payload)
        def scan(symbol,tf):
            if symbol=='B-USDT': observed.append(started.wait(3)); scanned.set()
            return item(symbol=symbol,rsi=4 if symbol=='A-USDT' else 50)
        with ExitStack() as stack:
            for name,value in {'STATE_FILE':self.runner/'alert_state.json','_alert_checkpoint':cp,'_signal_outbox':out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':threading.Event(),'_telegram_stop_event':threading.Event(),'_session_deadline':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','MAX_WORKERS':1,'_metrics':SessionMetrics()}.items():
                stack.enter_context(patch.object(s,name,value))
            for name,value in {'get_active_usdt_contracts':['A-USDT','B-USDT'],'get_24h_ticker_map':{}}.items(): stack.enter_context(patch.object(s,name,return_value=value))
            stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=scan)); stack.enter_context(patch.object(s,'telegram_api_request',side_effect=api)); stack.enter_context(patch('requests.sessions.Session.request',side_effect=AssertionError('network forbidden')))
            report=s.scan_cycle(state)
        self.assertEqual(observed,[True,True]); self.assertEqual(report.coverage,100); self.assertEqual(report.dispatch_counts,{'sent':1,'neutral':1})
        self.assertEqual(len(self.journal()),2); self.assertTrue(all(r['status']=='acknowledged' for r in self.journal().values()))
        self.assertEqual(SessionCheckpoint(self.runner/'alert_state.json').load()['zones'],{'A-USDT|1h':'long'})
    def test_manual_publisher_integration_with_reference_transport(self):
        from manual_publisher import ManualPublisher
        from test_manual_publisher import update
        from test_baseline import s
        self.claim(); cp=SessionCheckpoint(self.runner/'manual_state.json'); calls=[]
        def fake(method,payload):
            self.assertTrue(any(r['status']=='exposed' for r in self.journal().values())); return {'message_id':109 if method=='copyMessage' else 110}
        guard=ReferenceTransport(self.store,self.lease,fake)
        def api(method,payload):
            calls.append(method); return guard.send('manual-'+str(len(calls)),method,payload)
        publisher=ManualPublisher(self.runner/'manual_state.json',123,'-100456',api,s.TelegramRejected,checkpoint=cp,clock=lambda:1000)
        publisher.ingest([update(text='fixture')]); self.assertTrue(publisher.run_one())
        self.assertEqual(publisher.records['9']['destination_id'],109); self.assertEqual(calls,['copyMessage','sendMessage']); self.assertEqual(self.journal()['manual-1']['receipts'],[109])

    def test_expiry_after_gate_commit_no_new_transport(self):
        self.claim(); gate=self.store.gate; fake=Mock()
        def expire(*args):
            receipt=gate(*args); self.now+=1000; return receipt
        with patch.object(self.store,'gate',side_effect=expire),self.assertRaises(VaultError): ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
        fake.assert_not_called(); self.assertEqual(self.journal()['op']['status'],'exposed')
    def test_lost_gate_response_never_calls_transport(self):
        self.claim(); gate=self.store.gate; fake=Mock()
        def lose(*args):
            gate(*args); raise TimeoutError('fixture lost response')
        with patch.object(self.store,'gate',side_effect=lose),self.assertRaises(TimeoutError): ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
        fake.assert_not_called(); self.assertEqual(self.journal()['op']['status'],'exposed')
        with self.assertRaises(VaultError): ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
    def test_lost_ack_response_preserves_confirmed_evidence(self):
        self.claim(); ack=self.store.acknowledge; fake=Mock(return_value={'message_id':77})
        def lose(*args):
            ack(*args); raise TimeoutError('fixture lost response')
        with patch.object(self.store,'acknowledge',side_effect=lose),self.assertRaises(TimeoutError): ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
        self.assertEqual(self.journal()['op']['receipts'],[77]); self.assertEqual(self.journal()['op']['status'],'acknowledged')
        with self.assertRaises(VaultError): ReferenceTransport(self.store,self.lease,fake).send('op','sendMessage',PAYLOAD)
        fake.assert_called_once()
    def test_partial_album_blocks_clean_release(self):
        self.claim(); fake=Mock(return_value=[{'message_id':55}])
        with self.assertRaises(VaultError): ReferenceTransport(self.store,self.lease,fake).send('album','copyMessages',{'chat_id':'-100456','from_chat_id':123,'message_ids':[9,10]})
        with self.assertRaises(VaultError): self.store.release(self.runner,self.lease,self.head(),reviewed_operations=['album'])
        self.assertEqual(self.journal()['album']['receipts'],[55])

if __name__=='__main__': unittest.main()
