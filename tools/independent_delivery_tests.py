"""F.7c.1b.3a actual sender, independent timeout and optional edit fixture."""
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
from settlement_ledger import complete_head
from independent_delivery_fixture import IndependentDeliveryLedger,IndependentSyntheticDispatch
from independent_pin_witness import IndependentPinWitness,WitnessedRecovery
from retirement_ledger import signed_registration
from termination_review import FixtureSupervisor
from session_state import initialize,NAMES
from signal_outbox import DurableOutbox,KEY
from state_store import latest
from recovery_policy import FreshnessPolicy
from tools.admission_tests import s,observation
from tools.postgres_tests import admin,client,KEY as STORE_KEY

class IndependentDeliveryTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.base=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root=self.base/'runner'; self.root.mkdir(); initialize(self.root,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10); self.key=Ed25519PrivateKey.generate()
        self.v=IndependentDeliveryLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True)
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
        return IndependentSyntheticDispatch(self.cp,s,self.transport,policy=self.policy,synthetic_only=True).dispatch_head()
    def finish(self):
        return complete_head(self.cp,reviewed=True,synthetic_only=True)
    def recover(self):
        t=self.base/secrets.token_hex(8); t.mkdir(); r=self.c.recover(t,reviewed=True)
        self.assertFalse(r['authorized_to_send']); return t,r
    def run_with(self,transport):
        return IndependentSyntheticDispatch(self.cp,s,transport,policy=self.policy,synthetic_only=True).dispatch_head()
    def fail_at(self,method,dest):
        def transport(m,p):
            if (m,p['chat_id'])==(method,dest):
                self.calls.append((m,dest)); raise TimeoutError('fixture')
            return self.transport(m,p)
        return transport
    def test_normal_two_heads(self):
        self.enqueue('A-USDT','B-USDT')
        self.send(); self.assertEqual(self.finish(),1)
        self.send(); self.assertEqual(self.finish(),2)
        self.assertEqual(len(self.calls),8)
        self.assertEqual(len(self.recover()[1]['acknowledged']),8)
        self.forbidden.assert_not_called()
    def test_first_timeout_does_not_block_second_send(self):
        self.enqueue('A-USDT')
        with self.assertRaises(RuntimeError): self.run_with(self.fail_at('sendMessage','123'))
        self.assertEqual(self.calls,[('sendMessage','123'),('sendMessage','-100456')])
        t,r=self.recover()
        self.assertEqual(len(r['acknowledged']),1); self.assertEqual(len(r['uncertain']),1)
        self.assertEqual(len(latest(t/NAMES[0])[1][KEY]['items']),1)
        self.assertTrue(self.stop.is_set())
    def test_second_timeout_retains_first_send(self):
        self.enqueue('A-USDT')
        with self.assertRaises(RuntimeError): self.run_with(self.fail_at('sendMessage','-100456'))
        self.assertEqual(self.calls,[('sendMessage','123'),('sendMessage','-100456')])
        _,r=self.recover()
        self.assertEqual(len(r['acknowledged']),1); self.assertEqual(len(r['uncertain']),1)
    def test_first_edit_timeout_does_not_block_completion(self):
        self.enqueue('A-USDT','B-USDT')
        self.run_with(self.fail_at('editMessageText','123'))
        self.assertFalse(self.stop.is_set())
        self.assertEqual(self.finish(),1)
        self.assertEqual(len(self.calls),4)
        t,r=self.recover()
        self.assertEqual(len(r['acknowledged']),3); self.assertEqual(len(r['uncertain']),1)
        self.assertEqual(latest(t/NAMES[0])[1][KEY]['items'][0]['id'],2)
        self.send(); self.finish()
        self.assertEqual(len(self.calls),8)
        self.assertEqual(len(self.recover()[1]['uncertain']),1)
    def test_second_edit_timeout_preserved(self):
        self.enqueue('A-USDT')
        self.run_with(self.fail_at('editMessageText','-100456')); self.finish()
        self.assertEqual(len(self.recover()[1]['uncertain']),1)
    def test_both_edit_timeouts(self):
        self.enqueue('A-USDT')
        def transport(m,p):
            if m=='editMessageText':
                self.calls.append((m,p['chat_id'])); raise TimeoutError('fixture')
            return self.transport(m,p)
        self.run_with(transport); self.finish()
        _,r=self.recover()
        self.assertEqual(len(r['uncertain']),2); self.assertEqual(len(r['acknowledged']),2)
    def test_unknown_initial_send_never_completes(self):
        self.enqueue('A-USDT')
        with self.assertRaises(RuntimeError): self.run_with(self.fail_at('sendMessage','123'))
        old=self.w.current()
        with self.assertRaises(LedgerError): self.finish()
        self.assertEqual(self.w.current(),old)
    def test_storage_timeout_stops_other_destination(self):
        self.enqueue('A-USDT'); original=self.c.append
        def append(root,cmd):
            if cmd['kind']=='expose': raise TimeoutError('fixture storage timeout')
            return original(root,cmd)
        with patch.object(self.c,'append',side_effect=append):
            with self.assertRaises(Exception): self.send()
        self.assertEqual(self.calls,[]); self.assertTrue(self.stop.is_set())
    def test_ack_commit_timeout_stops_other_destination(self):
        self.enqueue('A-USDT'); original=self.c.append
        def append(root,cmd):
            if cmd['kind']=='ack': raise TimeoutError('fixture storage timeout')
            return original(root,cmd)
        with patch.object(self.c,'append',side_effect=append):
            with self.assertRaises(Exception): self.send()
        self.assertEqual(self.calls,[('sendMessage','123')]); self.assertTrue(self.stop.is_set())
        self.assertEqual(len(self.recover()[1]['uncertain']),1)
    def test_malformed_response_stops(self):
        self.enqueue('A-USDT')
        def malformed(m,p):
            self.calls.append((m,p['chat_id'])); return dict(message_id=7,chat=dict(id=999))
        with self.assertRaises(Exception): self.run_with(malformed)
        self.assertEqual(len(self.calls),1); self.assertTrue(self.stop.is_set())
    def test_no_duplicate_after_optional_edit(self):
        self.enqueue('A-USDT'); self.run_with(self.fail_at('editMessageText','123')); self.finish()
        self.enqueue('A-USDT')
        with self.assertRaises(LedgerError): self.send()
        self.assertEqual(len(self.calls),4)
    def test_unresolved_edit_blocks_release(self):
        self.enqueue('A-USDT'); self.run_with(self.fail_at('editMessageText','123')); self.finish()
        old=self.w.current()
        with self.assertRaises(LedgerError):
            self.c.append(self.root,dict(kind='release',epoch=1,token='a'*64,reviewed=True))
        self.assertEqual(self.w.current(),old)
    def test_workspace_loss_with_unresolved_edit(self):
        self.enqueue('A-USDT'); self.run_with(self.fail_at('editMessageText','123')); self.finish()
        shutil.rmtree(self.root)
        t,r=self.recover()
        self.assertEqual(latest(t/NAMES[0])[1][KEY]['items'],[])
        self.assertEqual(len(r['uncertain']),1); self.assertEqual(len(r['acknowledged']),3)
    def test_old_scope_reader_rejected(self):
        from settlement_ledger import SettlementLedger
        with self.assertRaises(LedgerError):
            SettlementLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True).inspect(self.w.current().ledger)

if __name__=='__main__': unittest.main(verbosity=2)
