"""F.7c.1b.1 actual scanner sender and real PostgreSQL fixture."""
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
from admission_checkpoint import AdmissionCheckpoint,AdmissionLedger
from alert_dispatch_fixture import AlertDispatchLedger,SyntheticAlertDispatch
from independent_pin_witness import IndependentPinWitness,WitnessedRecovery
from retirement_ledger import signed_registration
from termination_review import FixtureSupervisor
from session_state import initialize,NAMES
from signal_outbox import DurableOutbox,KEY
from state_store import latest
from recovery_policy import FreshnessPolicy
from tools.admission_tests import s,observation
from tools.postgres_tests import admin,client,KEY as STORE_KEY

class DispatchTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.base=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root=self.base/'runner'; self.root.mkdir(); initialize(self.root,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10); self.key=Ed25519PrivateKey.generate()
        self.v=AlertDispatchLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True)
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
        self.out=DurableOutbox(self.cp,self.cp.load())
        self.policy=FreshnessPolicy()
        for name,value in {'_session_stop_event':self.stop,'_telegram_stop_event':self.stop,'_session_deadline':None,'_freshness_policy':self.policy}.items():
            stack.enter_context(patch.object(s,name,value))
        self.forbidden=stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('live transport forbidden')))
        self.calls=[]
    def transport(self,method,p):
        self.calls.append((method,p['chat_id']))
        state=self.v.inspect(self.w.current().ledger)
        self.assertTrue(any(r['status']=='exposed' for r in state['operations'].values()))
        if len(self.calls)==2:
            self.assertEqual(sum(r['status']=='ack' for r in state['operations'].values()),1)
        return dict(message_id=p.get('message_id',7),chat=dict(id=int(p['chat_id'])))
    def run_head(self,transport=None):
        r=SyntheticAlertDispatch(self.cp,s,transport or self.transport,policy=self.policy,synthetic_only=True).dispatch_head()
        self.forbidden.assert_not_called(); return r
    def recover(self):
        t=self.base/secrets.token_hex(8); t.mkdir(); r=self.c.recover(t,reviewed=True)
        self.assertFalse(r['authorized_to_send'])
        return t,r
    def test_actual_sender_order_and_atomic_receipts(self):
        e=self.out.enqueue(observation()); r=self.run_head()
        self.assertEqual(self.calls,[('sendMessage','123'),('sendMessage','-100456'),('editMessageText','123'),('editMessageText','-100456')])
        self.assertEqual(r['receipts'],{'123':7,'-100456':7}); self.assertEqual(r['entry_id'],e['id'])
        t,evidence=self.recover()
        self.assertEqual(len(evidence['acknowledged']),4)
        self.assertEqual(latest(t/NAMES[0])[1][KEY]['items'],[e])
    def test_short_signal(self):
        self.out.enqueue(observation(rsi=99)); self.run_head()
        self.assertEqual(len(self.calls),4)
    def test_workspace_loss_after_all_ack(self):
        self.out.enqueue(observation()); self.run_head()
        files={n:(self.root/n).read_bytes() for n in NAMES}; shutil.rmtree(self.root)
        target,r=self.recover()
        self.assertEqual({n:(target/n).read_bytes() for n in NAMES},files)
        self.assertEqual(len(r['acknowledged']),4)
    def test_no_automatic_duplicate_dispatch(self):
        self.out.enqueue(observation()); self.run_head()
        with self.assertRaises(LedgerError): self.run_head()
        self.assertEqual(len(self.calls),4)
    def test_ambiguous_first_send_stops(self):
        self.out.enqueue(observation())
        def fail(method,p): self.calls.append((method,p['chat_id'])); raise TimeoutError('fixture')
        with self.assertRaises(Exception): self.run_head(fail)
        self.assertTrue(self.stop.is_set()); self.assertEqual(len(self.calls),1)
        _,r=self.recover(); self.assertEqual(len(r['uncertain']),1)
    def test_second_send_ambiguity_retains_first(self):
        self.out.enqueue(observation())
        def fail(method,p):
            if p['chat_id']=='-100456': self.calls.append((method,p['chat_id'])); raise TimeoutError('fixture')
            return self.transport(method,p)
        with self.assertRaises(Exception): self.run_head(fail)
        _,r=self.recover()
        self.assertEqual(len(r['acknowledged']),1); self.assertEqual(len(r['uncertain']),1)
        self.assertEqual(len(self.calls),2)
    def test_wrong_response_chat_blocks(self):
        self.out.enqueue(observation())
        with self.assertRaises(Exception):
            self.run_head(lambda method,p:dict(message_id=7,chat=dict(id=999)))
        _,r=self.recover(); self.assertEqual(len(r['uncertain']),1); self.assertFalse(r['acknowledged'])
    def test_neutral_head_not_sent(self):
        self.out.enqueue(observation(rsi=50))
        with self.assertRaises(LedgerError): self.run_head()
        self.assertFalse(self.calls)
    def test_edit_failure_not_resend(self):
        self.out.enqueue(observation())
        def fail(method,p):
            if method=='editMessageText': raise TimeoutError('fixture')
            return self.transport(method,p)
        with self.assertRaises(Exception): self.run_head(fail)
        _,r=self.recover(); self.assertEqual(len(r['acknowledged']),2)
        self.assertTrue(r['uncertain']); self.assertTrue(self.stop.is_set())
    def test_admission_legacy_denied(self):
        self.out.enqueue(observation())
        with self.assertRaises(LedgerError):
            AdmissionLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True).inspect(self.w.current().ledger)
    def test_fifo_never_removed(self):
        self.out.enqueue(observation()); self.run_head()
        old=self.w.current()
        raw=self.cp.verify()[1]; raw[KEY]['items']=[]
        with self.assertRaises(LedgerError): self.cp.save(raw)
        self.assertEqual(self.w.current(),old)
        t,_=self.recover(); self.assertEqual(len(latest(t/NAMES[0])[1][KEY]['items']),1)

if __name__=='__main__': unittest.main(verbosity=2)
