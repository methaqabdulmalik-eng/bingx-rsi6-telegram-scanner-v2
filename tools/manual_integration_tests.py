"""F.7c.1b.3b actual manual publisher, witnessed PostgreSQL."""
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
from independent_delivery_fixture import IndependentSyntheticDispatch
from manual_integration_fixture import ManualIntegrationLedger,SyntheticManualRuntime
import time
from independent_pin_witness import IndependentPinWitness,WitnessedRecovery
from retirement_ledger import signed_registration
from termination_review import FixtureSupervisor
from session_state import initialize,NAMES
from signal_outbox import DurableOutbox,KEY
from state_store import latest
from recovery_policy import FreshnessPolicy
from tools.admission_tests import s,observation
from tools.postgres_tests import admin,client,KEY as STORE_KEY

class ManualIntegrationTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.base=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root=self.base/'runner'; self.root.mkdir(); initialize(self.root,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10); self.key=Ed25519PrivateKey.generate()
        self.v=ManualIntegrationLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True)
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
    def manual(self,transport=None):
        self.now=time.time()-10
        return SyntheticManualRuntime(self.cp,transport or self.manual_transport,s.TelegramRejected,
                                      clock=lambda:self.now,synthetic_only=True)
    def update(self,mid,album=None,owner=123):
        return dict(update_id=mid+100,message=dict(message_id=mid,media_group_id=album,
                    chat=dict(id=owner,type='private'),text='NOT STORED',**{'from':dict(id=owner,is_bot=False)}))
    def manual_transport(self,method,p):
        self.calls.append((method,p['chat_id']))
        if method=='copyMessages':
            return [dict(message_id=100+i) for i in range(len(p['message_ids']))]
        return dict(message_id=200+len(self.calls),chat=dict(id=int(p['chat_id'])))
    def test_single_copy_and_confirmation(self):
        m=self.manual(); m.ingest([self.update(9)])
        self.assertTrue(m.run_one())
        self.assertEqual(self.calls,[('copyMessage','-100456'),('sendMessage',123)])
        t,r=self.recover()
        self.assertEqual(len(r['acknowledged']),2)
        self.assertEqual(latest(t/NAMES[2])[1]['manual']['records']['9']['destination_id'],201)
    def test_album_order_and_settle(self):
        m=self.manual(); m.ingest([self.update(10,'a'),self.update(9,'a')])
        self.assertFalse(m.run_one()); self.now+=3
        self.assertTrue(m.run_one())
        t,r=self.recover(); records=latest(t/NAMES[2])[1]['manual']['records']
        self.assertEqual([records[str(i)]['destination_id'] for i in (9,10)],[100,101])
        self.assertEqual(len(r['acknowledged']),2)
    def test_authorization_and_no_message_content(self):
        m=self.manual(); m.ingest([self.update(9,owner=555),self.update(10)])
        raw=m.verify()[1]; self.assertEqual(set(raw['manual']['records']),{'10'})
        self.assertNotIn('NOT STORED',str(raw))
        self.assertNotIn('receiver_batch',raw['manual'])
    def test_duplicate_update_no_second_copy(self):
        m=self.manual(); u=self.update(9); m.ingest([u]); m.run_one()
        old=self.w.current(); m.ingest([u]); self.assertFalse(m.run_one())
        self.assertEqual(self.w.current(),old); self.assertEqual(len(self.calls),2)
    def test_partial_album_never_invents_receipts(self):
        def partial(method,p): self.calls.append((method,p['chat_id'])); return [dict(message_id=100)]
        m=self.manual(partial); m.ingest([self.update(9,'a'),self.update(10,'a')]); self.now+=3
        with self.assertRaises(Exception): m.run_one()
        t,r=self.recover(); self.assertEqual(len(r['uncertain']),1); self.assertFalse(r['acknowledged'])
        self.assertEqual([x['status'] for x in latest(t/NAMES[2])[1]['manual']['records'].values()],['in_flight','in_flight'])
    def test_copy_timeout_blocks_replay(self):
        def fail(method,p): self.calls.append((method,p['chat_id'])); raise TimeoutError('fixture')
        m=self.manual(fail); m.ingest([self.update(9)])
        with self.assertRaises(Exception): m.run_one()
        self.assertEqual(len(self.calls),1); self.assertTrue(self.stop.is_set())
        self.assertEqual(len(self.recover()[1]['uncertain']),1)
    def test_confirmation_failure_preserves_copy(self):
        def fail(method,p):
            if method=='sendMessage': raise TimeoutError('fixture')
            return self.manual_transport(method,p)
        m=self.manual(fail); m.ingest([self.update(9)])
        with self.assertRaises(Exception): m.run_one()
        t,r=self.recover()
        self.assertEqual(len(r['uncertain']),1); self.assertEqual(len(r['acknowledged']),1)
        self.assertEqual(latest(t/NAMES[2])[1]['manual']['records']['9']['status'],'acknowledged')
    def test_ack_storage_failure_blocks_confirmation(self):
        m=self.manual(); m.ingest([self.update(9)])
        original=self.c.append
        def append(root,cmd):
            if cmd['kind']=='ack': raise OSError('fixture')
            return original(root,cmd)
        with patch.object(self.c,'append',side_effect=append):
            with self.assertRaises(Exception): m.run_one()
        self.assertEqual(len(self.calls),1); self.assertEqual(len(self.recover()[1]['uncertain']),1)
    def test_mixed_manual_and_alert_history(self):
        m=self.manual(); m.ingest([self.update(9)]); m.run_one()
        self.enqueue('A-USDT'); self.send(); self.finish()
        m.ingest([self.update(10)]); m.run_one()
        t,r=self.recover()
        self.assertEqual(len(r['acknowledged']),8)
        self.assertEqual(set(latest(t/NAMES[2])[1]['manual']['records']),{'9','10'})
    def test_workspace_loss_after_manual_ack(self):
        m=self.manual(); m.ingest([self.update(9)]); m.run_one()
        files={n:(self.root/n).read_bytes() for n in NAMES}; shutil.rmtree(self.root)
        t,r=self.recover()
        self.assertEqual({n:(t/n).read_bytes() for n in NAMES},files)
        self.assertEqual(len(r['acknowledged']),2)
    def test_manual_mutation_without_intent_denied(self):
        m=self.manual(); m.ingest([self.update(9)])
        raw=m.verify()[1]; raw['manual']['records'].pop('9'); old=self.w.current()
        with self.assertRaises(LedgerError): m.save(raw)
        self.assertEqual(self.w.current(),old)
    def test_old_scope_reader_denied(self):
        from independent_delivery_fixture import IndependentDeliveryLedger
        with self.assertRaises(LedgerError):
            IndependentDeliveryLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True).inspect(self.w.current().ledger)

if __name__=='__main__': unittest.main(verbosity=2)
