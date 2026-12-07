"""F.7-FINAL: integrated synthetic retry, interruption and capacity checks."""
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
from zone_integration_fixture import ZoneIntegrationLedger,process_head
from final_integration_fixture import FinalFixtureLedger,VerifiedRetryTransport,sign_rejection,usage_report
import os
from datetime import datetime,timezone,timedelta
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

class FinalFixtureTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.base=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root=self.base/'runner'; self.root.mkdir(); initialize(self.root,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10); self.key=Ed25519PrivateKey.generate()
        self.reject_key=Ed25519PrivateKey.generate()
        self.v=FinalFixtureLedger(client,self.scope,STORE_KEY,self.key.public_key(),self.reject_key.public_key(),synthetic_only=True)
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
    def add(self,rsi,symbol='A-USDT',**updates):
        out=DurableOutbox(self.cp,self.cp.load())
        return out.enqueue(dict(observation(symbol,rsi),**updates))
    def step(self,transport=None):
        return process_head(self.cp,s,transport or self.transport,policy=self.policy,synthetic_only=True)
    def rejection(self,method,p,*,signer=None,wrong_pin=False):
        with self.v._tx() as cur:
            state,_=self.v._replay(cur,self.cp.pin.ledger)
            journal=self.v._journal(cur,state)
            matches=[(op,r) for op,r in journal.items() if r['status']=='exposed' and r['method']==method and r['payload']==p]
        self.assertEqual(len(matches),1)
        op,row=matches[0]
        pin=self.cp.pin
        if wrong_pin:
            from postgres_checkpoint import SnapshotPin
            pin=SnapshotPin(pin.ledger,'b'*64)
        return sign_rejection(signer or self.reject_key,self.scope,self.cp.epoch,pin,op,row['payload_sha'],row.get('retry_count',0)+1,1)
    def retry(self,transport):
        return VerifiedRetryTransport(self.cp,transport,synthetic_only=True)
    def test_alert_429_same_operation_retry(self):
        self.add(4)
        calls=[]
        def provider(m,p):
            calls.append((m,p['chat_id']))
            if len(calls)==1: return self.rejection(m,p)
            return self.transport(m,p)
        result=self.step(self.retry(provider))
        self.assertEqual(result['outcome'],'sent')
        self.assertEqual(calls[:3],[('sendMessage','123'),('sendMessage','123'),('sendMessage','-100456')])
        state=self.v.inspect(self.w.current().ledger)
        self.assertEqual(len(state['operations']),4)
        self.assertEqual(sum(r.get('retry_count',0) for r in state['operations'].values()),1)
        self.assertEqual(len(self.recover()[1]['acknowledged']),4)
    def test_manual_album_retry_same_ids(self):
        calls=[]
        def provider(m,p):
            calls.append((m,dict(p)))
            if len(calls)==1: return self.rejection(m,p)
            return self.manual_transport(m,p)
        runtime=self.manual(self.retry(provider))
        runtime.ingest([self.update(9,'a'),self.update(10,'a')]); self.now+=3
        self.assertTrue(runtime.run_one())
        self.assertEqual(calls[0],calls[1])
        t,r=self.recover()
        self.assertEqual(len(r['acknowledged']),2)
        self.assertEqual([latest(t/NAMES[2])[1]['manual']['records'][str(i)]['destination_id'] for i in (9,10)],[100,101])
    def test_wrong_signer_not_retried(self):
        self.add(4); calls=[]
        def provider(m,p):
            calls.append(m)
            return self.rejection(m,p,signer=Ed25519PrivateKey.generate())
        with self.assertRaises(Exception): self.step(self.retry(provider))
        self.assertEqual(calls,['sendMessage'])
        self.assertEqual(len(self.recover()[1]['uncertain']),1)
    def test_wrong_snapshot_not_retried(self):
        self.add(4); calls=[]
        def provider(m,p):
            calls.append(m)
            return self.rejection(m,p,wrong_pin=True)
        with self.assertRaises(Exception): self.step(self.retry(provider))
        self.assertEqual(calls,['sendMessage'])
    def test_ambiguous_timeout_no_retry(self):
        self.add(4); calls=[]
        def provider(m,p): calls.append(m); raise TimeoutError('fixture')
        with self.assertRaises(Exception): self.step(self.retry(provider))
        self.assertEqual(calls,['sendMessage','sendMessage'])
        self.assertEqual(len(self.recover()[1]['uncertain']),2)
    def test_second_rejection_exhausts_retry(self):
        self.add(4); calls=[]
        def provider(m,p): calls.append(m); return self.rejection(m,p)
        with self.assertRaises(Exception): self.step(self.retry(provider))
        self.assertEqual(calls,['sendMessage','sendMessage'])
        self.assertEqual(len(self.recover()[1]['uncertain']),1)
    def test_child_exit_after_exposure_preserves_fifo(self):
        self.add(4)
        pid=os.fork()
        if pid==0:
            try:
                self.step(lambda m,p:os._exit(73))
            except BaseException: os._exit(74)
            os._exit(75)
        _,status=os.waitpid(pid,0)
        self.assertEqual(os.waitstatus_to_exitcode(status),73)
        shutil.rmtree(self.root)
        t,r=self.recover()
        self.assertEqual(len(r['uncertain']),1); self.assertFalse(r['acknowledged'])
        self.assertEqual(len(latest(t/NAMES[0])[1][KEY]['items']),1)
    def test_child_exit_after_completion_restores_ack(self):
        self.add(4)
        pid=os.fork()
        if pid==0:
            try:
                self.step()
                os._exit(0)
            except BaseException: os._exit(74)
        _,status=os.waitpid(pid,0)
        self.assertEqual(os.waitstatus_to_exitcode(status),0)
        shutil.rmtree(self.root)
        t,r=self.recover()
        self.assertEqual(len(r['acknowledged']),4)
        self.assertEqual(latest(t/NAMES[0])[1][KEY]['items'],[])
    def test_storage_inventory_after_mixed_workload(self):
        initial=usage_report(self.cp)
        self.add(4); self.step()
        m=self.manual(); m.ingest([self.update(9)]); m.run_one()
        self.add(50); self.step()
        end=usage_report(self.cp)
        self.assertGreater(end['snapshot_bytes'],initial['snapshot_bytes'])
        self.assertEqual(end['snapshots'],end['revision']+1)
        self.assertEqual(end['bindings'],6)
        self.assertFalse(end['near_capacity'])
        print('F7_FINAL_USAGE '+__import__('json').dumps(end,sort_keys=True),flush=True)
    def test_legacy_scope_denied(self):
        with self.assertRaises(LedgerError):
            ZoneIntegrationLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True).inspect(self.w.current().ledger)

if __name__=='__main__': unittest.main(verbosity=2)
