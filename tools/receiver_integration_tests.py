"""F.7c.1b.3c.1 real PG and original publisher, synthetic polling."""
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
from receiver_integration_fixture import ReceiverIntegrationLedger,SyntheticReceiver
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

class ReceiverIntegrationTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.base=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root=self.base/'runner'; self.root.mkdir(); initialize(self.root,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10); self.key=Ed25519PrivateKey.generate()
        self.v=ReceiverIntegrationLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True)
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
    def receiver(self,batches,*,webhook=''):
        self.reads=[]; self.mono=100.0
        runtime=self.manual()
        def transport(method,payload):
            self.reads.append((method,dict(payload)))
            if method=='getWebhookInfo': return {'url':webhook}
            if method!='getUpdates': raise AssertionError('unexpected read')
            reply=batches.pop(0)
            if isinstance(reply,Exception): raise reply
            return reply
        r=SyntheticReceiver(runtime,transport,clock=lambda:self.mono,synthetic_only=True)
        return r,runtime
    def test_offset_only_after_durable_batch(self):
        r,m=self.receiver([[self.update(9),self.update(10)],[]])
        self.assertTrue(r.check_webhook())
        r.poll()
        t,_=self.recover()
        proof=latest(t/NAMES[2])[1]['manual']['receiver_batch']
        self.assertEqual(proof,dict(next_offset=111,update_ids=[109,110]))
        self.assertNotIn('offset',self.reads[-1][1])
        r.poll()
        self.assertEqual(self.reads[-1][1]['offset'],111)
    def test_empty_batch_invalidates_offset(self):
        r,m=self.receiver([[self.update(9)],[],[]])
        r.check_webhook(); r.poll(); r.poll(); r.poll()
        self.assertNotIn('offset',self.reads[-1][1])
    def test_expired_permit_omits_offset(self):
        r,m=self.receiver([[self.update(9)],[]])
        r.check_webhook(); r.poll(); self.mono+=61; r.poll()
        self.assertNotIn('offset',self.reads[-1][1])
    def test_timeout_discards_permit_without_retry(self):
        r,m=self.receiver([[self.update(9)],TimeoutError('read timeout'),[]])
        r.check_webhook(); r.poll()
        with self.assertRaises(TimeoutError): r.poll()
        self.assertFalse(self.stop.is_set())
        self.assertEqual(self.reads[-1][1]['offset'],110)
        r.poll()
        self.assertNotIn('offset',self.reads[-1][1])
    def test_webhook_active_blocks_poll(self):
        r,m=self.receiver([[]],webhook='https://fixture.invalid')
        self.assertFalse(r.check_webhook())
        with self.assertRaises(LedgerError): r.poll()
        self.assertEqual(len(self.reads),1)
    def test_duplicate_update_ids_block(self):
        r,m=self.receiver([[self.update(9),self.update(9)]])
        r.check_webhook(); old=self.w.current()
        with self.assertRaises(LedgerError): r.poll()
        self.assertEqual(self.w.current(),old); self.assertTrue(self.stop.is_set())
    def test_response_below_acknowledged_offset_rejected(self):
        r,m=self.receiver([[self.update(9)],[self.update(9)]])
        r.check_webhook(); r.poll(); old=self.w.current()
        with self.assertRaises(LedgerError): r.poll()
        self.assertEqual(self.w.current(),old)
    def test_unauthorized_update_acknowledged_not_published(self):
        r,m=self.receiver([[self.update(9,owner=555)],[]])
        r.check_webhook(); r.poll()
        self.assertEqual(m.verify()[1]['manual']['records'],{})
        self.assertFalse(m.run_one())
        r.poll(); self.assertEqual(self.reads[-1][1]['offset'],110)
        self.assertEqual(self.calls,[])
    def test_album_poll_publish_and_next_offset(self):
        r,m=self.receiver([[self.update(10,'a'),self.update(9,'a')],[]])
        r.check_webhook(); r.poll(); self.now+=3
        self.assertTrue(m.run_one())
        self.assertEqual(self.calls,[('copyMessages','-100456'),('sendMessage',123)])
        r.poll(); self.assertEqual(self.reads[-1][1]['offset'],111)
        self.assertEqual(len(self.recover()[1]['acknowledged']),2)
    def test_lost_ingest_reply_never_permits_offset(self):
        r,m=self.receiver([[self.update(9)]])
        r.check_webhook(); original=self.c.append
        def fault(stage,pin):
            if stage=='after_commit': raise OSError('fixture lost reply')
        def append(root,cmd): return original(root,cmd,_fault=fault)
        with patch.object(self.c,'append',side_effect=append):
            with self.assertRaises(OSError): r.poll()
        self.assertTrue(self.stop.is_set())
        self.assertIsNone(r._permit)
        with self.assertRaises(LedgerError): self.w.current()
        self.c.reconcile_committed(reviewed=True)
        t,_=self.recover()
        self.assertIn('9',latest(t/NAMES[2])[1]['manual']['records'])
    def test_restart_never_reuses_stored_offset(self):
        r,m=self.receiver([[self.update(9)]])
        r.check_webhook(); r.poll()
        t,_=self.recover()
        cp=AdmissionCheckpoint(self.c,t,1,'a'*64,stop=threading.Event(),synthetic_only=True)
        runtime=SyntheticManualRuntime(cp,self.manual_transport,s.TelegramRejected,clock=lambda:self.now,synthetic_only=True)
        calls=[]
        def transport(method,p):
            calls.append((method,p)); return {'url':''} if method=='getWebhookInfo' else []
        new=SyntheticReceiver(runtime,transport,synthetic_only=True)
        new.check_webhook(); new.poll()
        self.assertNotIn('offset',calls[-1][1])
    def test_second_receiver_local_binding_refused(self):
        r,m=self.receiver([[]])
        with self.assertRaises(LedgerError):
            SyntheticReceiver(m,lambda *a:[],synthetic_only=True)
    def test_stale_proof_after_other_ingestion_blocks(self):
        r,m=self.receiver([[self.update(9)],[]])
        r.check_webhook(); r.poll()
        m.ingest([self.update(10)])
        with self.assertRaises(LedgerError): r.poll()
        self.assertEqual(len(self.reads),2)
    def test_old_scope_reader_rejected(self):
        with self.assertRaises(LedgerError):
            ManualIntegrationLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True).inspect(self.w.current().ledger)

if __name__=='__main__': unittest.main(verbosity=2)
