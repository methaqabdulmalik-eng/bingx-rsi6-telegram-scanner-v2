"""F.7c.1b.2 real PostgreSQL FIFO settlement and immutable history."""
from contextlib import ExitStack
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from delta_ledger import LedgerError
from admission_checkpoint import AdmissionCheckpoint
from alert_dispatch_fixture import AlertDispatchLedger,SyntheticAlertDispatch
from settlement_ledger import SettlementLedger,complete_head,_complete_plan
from independent_pin_witness import IndependentPinWitness,WitnessedRecovery
from retirement_ledger import signed_registration
from termination_review import FixtureSupervisor
from session_state import initialize,NAMES
from signal_outbox import DurableOutbox,KEY
from state_store import latest
from recovery_policy import FreshnessPolicy
from tools.admission_tests import s,observation
from tools.postgres_tests import admin,client,KEY as STORE_KEY

class SettlementTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.base=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root=self.base/'runner'; self.root.mkdir(); initialize(self.root,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10); self.key=Ed25519PrivateKey.generate()
        self.v=SettlementLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True)
        p=self.v.bootstrap_checkpoint(self.root,admin,reviewed=True)
        self.w=IndependentPinWitness.create(self.base/'pin.db',self.scope,bytes(reversed(range(32))),p,reviewed=True,synthetic_only=True)
        self.c=WitnessedRecovery(self.v,self.w,synthetic_only=True)
        proc=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])
        def cleanup():
            if proc.poll() is None: proc.terminate()
            proc.wait(timeout=5)
        self.addCleanup(cleanup)
        sup=FixtureSupervisor(proc,self.scope,1,self.key,synthetic_only=True)
        self.c.append(self.root,dict(kind='claim',epoch=1,token='a'*64,ttl=60000,registration=signed_registration(sup,p,'a'*64,60000)))
        self.stop=threading.Event()
        self.cp=AdmissionCheckpoint(self.c,self.root,1,'a'*64,stop=self.stop,synthetic_only=True)
        self.policy=FreshnessPolicy()
        for name,value in {'_session_stop_event':self.stop,'_telegram_stop_event':self.stop,'_session_deadline':None,'_freshness_policy':self.policy}.items():
            stack.enter_context(patch.object(s,name,value))
        self.forbidden=stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('live transport forbidden')))
        self.calls=[]
    def enqueue(self,*symbols):
        out=DurableOutbox(self.cp,self.cp.load())
        return [out.enqueue(observation(symbol)) for symbol in symbols]
    def transport(self,method,p):
        self.calls.append((method,p['chat_id']))
        return dict(message_id=p.get('message_id',len(self.calls)),chat=dict(id=int(p['chat_id'])))
    def send(self):
        return SyntheticAlertDispatch(self.cp,s,self.transport,policy=self.policy,synthetic_only=True).dispatch_head()
    def finish(self):
        return complete_head(self.cp,reviewed=True,synthetic_only=True)
    def recover(self):
        t=self.base/secrets.token_hex(8); t.mkdir(); r=self.c.recover(t,reviewed=True)
        self.assertFalse(r['authorized_to_send']); return t,r
    def prepare(self):
        self.enqueue('A-USDT','B-USDT'); self.send()
        return self.w.current()
    def test_two_signals_complete_in_order(self):
        self.prepare(); self.assertEqual(self.finish(),1)
        self.assertEqual(self.cp.verify()[1][KEY]['items'][0]['id'],2)
        self.send(); self.assertEqual(self.finish(),2)
        self.assertEqual(len(self.calls),8)
        state=self.v.inspect(self.w.current().ledger)
        self.assertEqual(set(state['completed']),{'1','2'})
        self.assertEqual(len(state['operations']),8)
        t,r=self.recover()
        raw=latest(t/NAMES[0])[1]
        self.assertEqual(raw[KEY]['items'],[])
        self.assertEqual(raw['zones'],{'A-USDT|1h':'long','B-USDT|1h':'long'})
        self.assertEqual(len(r['acknowledged']),8); self.forbidden.assert_not_called()
    def test_workspace_loss_after_completion(self):
        self.prepare(); self.finish()
        files={n:(self.root/n).read_bytes() for n in NAMES}; shutil.rmtree(self.root)
        target,r=self.recover()
        self.assertEqual({n:(target/n).read_bytes() for n in NAMES},files)
        self.assertEqual(len(r['acknowledged']),4)
    def test_no_completion_before_delivery(self):
        self.enqueue('A-USDT'); old=self.w.current()
        with self.assertRaises(LedgerError): self.finish()
        self.assertEqual(self.w.current(),old)
    def test_no_duplicate_completion(self):
        self.enqueue('A-USDT'); self.send(); self.finish(); old=self.w.current()
        with self.assertRaises(LedgerError): self.finish()
        self.assertEqual(self.w.current(),old)
    def test_no_unreviewed_completion(self):
        self.prepare()
        with self.assertRaises(LedgerError): complete_head(self.cp,synthetic_only=True)
    def test_exact_head_only(self):
        old=self.prepare(); raw=self.cp.verify()[1]; manual=latest(self.root/NAMES[2])[1]
        journal=self.v.inspect(old.ledger)['operations']
        eid,ops,result=_complete_plan(self.scope,raw,manual,journal)
        result[KEY]['items'][0]['snapshot']['rsi']=99
        self.cp.local.save(result)
        with self.assertRaises(LedgerError):
            self.c.append(self.root,dict(kind='complete',epoch=1,token='a'*64,entry_id=eid,operations=ops,snapshot_digest=old.digest))
        self.assertEqual(self.w.current(),old)
    def test_wrong_snapshot_proof(self):
        old=self.prepare(); raw=self.cp.verify()[1]; manual=latest(self.root/NAMES[2])[1]
        eid,ops,result=_complete_plan(self.scope,raw,manual,self.v.inspect(old.ledger)['operations'])
        self.cp.local.save(result)
        with self.assertRaises(LedgerError):
            self.c.append(self.root,dict(kind='complete',epoch=1,token='a'*64,entry_id=eid,operations=ops,snapshot_digest='b'*64))
        self.assertEqual(self.w.current(),old)
    def test_lost_reply_after_commit(self):
        self.prepare(); original=self.c.append
        def fault(stage,pin):
            if stage=='after_commit': raise OSError('fixture lost reply')
        with patch.object(self.c,'append',side_effect=lambda root,cmd:original(root,cmd,_fault=fault)):
            with self.assertRaises(OSError): self.finish()
        self.assertTrue(self.stop.is_set())
        with self.assertRaises(LedgerError): self.w.current()
        self.c.reconcile_committed(reviewed=True)
        t,r=self.recover()
        self.assertEqual(latest(t/NAMES[0])[1][KEY]['items'][0]['id'],2)
        self.assertEqual(len(r['acknowledged']),4)
    def test_rollback_before_commit(self):
        old=self.prepare(); original=self.c.append
        def fault(stage,pin):
            if stage=='before_commit': raise OSError('fixture interruption')
        with patch.object(self.c,'append',side_effect=lambda root,cmd:original(root,cmd,_fault=fault)):
            with self.assertRaises(OSError): self.finish()
        self.assertEqual(self.w.evidence()[0],old)
        with self.assertRaises(LedgerError): self.c.reconcile_committed(reviewed=True)
    def test_historical_snapshot_tamper(self):
        old=self.prepare(); self.finish()
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('UPDATE f63_candidate.snapshot SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s AND revision=%s',(self.scope,old.ledger.revision))
        finally: db.close()
        with self.assertRaises(LedgerError): self.recover()
    def test_historical_snapshot_missing(self):
        old=self.prepare(); self.finish()
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('DELETE FROM f63_candidate.snapshot WHERE scope=%s AND revision=%s',(self.scope,old.ledger.revision))
        finally: db.close()
        with self.assertRaises(LedgerError): self.recover()
    def test_old_adapter_refused(self):
        self.prepare(); self.finish()
        with self.assertRaises(LedgerError):
            AlertDispatchLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True).inspect(self.w.current().ledger)
    def test_completed_pair_not_automatically_resent(self):
        self.enqueue('A-USDT'); self.send(); self.finish()
        self.enqueue('A-USDT')
        with self.assertRaises(LedgerError): self.send()
        self.assertEqual(len(self.calls),4)
    def test_duplicate_historical_receipt_blocks(self):
        self.prepare(); self.finish()
        with self.assertRaises(Exception):
            SyntheticAlertDispatch(self.cp,s,lambda method,p:dict(message_id=1,chat=dict(id=int(p['chat_id']))),policy=self.policy,synthetic_only=True).dispatch_head()
        _,r=self.recover()
        self.assertEqual(len(r['acknowledged']),4); self.assertEqual(len(r['uncertain']),1)

if __name__=='__main__': unittest.main(verbosity=2)
