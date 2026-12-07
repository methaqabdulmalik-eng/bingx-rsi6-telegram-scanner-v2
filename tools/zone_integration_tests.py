"""F.7c.1b.3c.2a exact signal zones with real PostgreSQL."""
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

class ZoneIntegrationTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.base=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root=self.base/'runner'; self.root.mkdir(); initialize(self.root,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10); self.key=Ed25519PrivateKey.generate()
        self.v=ZoneIntegrationLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True)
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
    def test_neutral_without_zone(self):
        self.add(50); self.assertEqual(self.step()['outcome'],'neutral')
        self.assertEqual(self.calls,[])
        t,r=self.recover(); self.assertEqual(latest(t/NAMES[0])[1][KEY]['items'],[])
        self.assertFalse(r['acknowledged'])
    def test_duplicate_zone_suppressed(self):
        self.add(4); self.step(); self.add(5)
        self.assertEqual(self.step()['outcome'],'duplicate_suppressed')
        self.assertEqual(len(self.calls),4)
        t,r=self.recover()
        self.assertEqual(latest(t/NAMES[0])[1]['zones'],{'A-USDT|1h':'long'})
        self.assertEqual(len(r['acknowledged']),4)
    def test_neutral_rearms_and_new_long(self):
        self.add(4); self.step(); self.add(50)
        self.assertEqual(self.step()['outcome'],'rearmed')
        self.assertEqual(self.cp.verify()[1]['zones'],{})
        self.add(4); self.step()
        self.assertEqual(len(self.calls),8)
        self.assertEqual(len(self.recover()[1]['acknowledged']),8)
    def test_direct_long_short_reversal(self):
        self.add(5); self.step(); self.add(98); self.step()
        self.assertEqual(self.cp.verify()[1]['zones'],{'A-USDT|1h':'short'})
        self.assertEqual(len(self.calls),8)
        self.assertEqual(len(self.recover()[1]['acknowledged']),8)
    def test_direct_short_long_reversal(self):
        self.add(99); self.step(); self.add(1); self.step()
        self.assertEqual(self.cp.verify()[1]['zones'],{'A-USDT|1h':'long'})
        self.assertEqual(len(self.calls),8)
    def test_other_pair_zone_unchanged(self):
        self.add(4); self.step(); self.add(99,'B-USDT'); self.step()
        self.add(50); self.step()
        self.assertEqual(self.cp.verify()[1]['zones'],{'B-USDT|1h':'short'})
        self.assertEqual(len(self.calls),8)
    def test_neutral_history_survives_workspace_loss(self):
        self.add(4); self.step(); self.add(50); self.step()
        old=self.v.inspect(self.w.current().ledger)
        self.assertEqual(old['completed']['2']['operations'],[])
        shutil.rmtree(self.root)
        t,r=self.recover()
        self.assertEqual(latest(t/NAMES[0])[1]['zones'],{})
        self.assertEqual(len(r['acknowledged']),4)
    def test_unresolved_send_blocks_neutral(self):
        self.add(4); self.add(50)
        def timeout(m,p): raise TimeoutError('fixture')
        with self.assertRaises(Exception): self.step(timeout)
        t,r=self.recover()
        self.assertEqual(len(latest(t/NAMES[0])[1][KEY]['items']),2)
        self.assertEqual(len(r['uncertain']),2)
        self.assertFalse(r['acknowledged'])
    def test_stale_neutral_rejected_even_direct_completion(self):
        self.add(50,detected_at=(datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat())
        old=self.w.current()
        with self.assertRaises(Exception): self.finish()
        self.assertEqual(self.w.current(),old)
        self.assertFalse(self.calls)
    def test_lost_no_effect_commit_reply(self):
        self.add(50); original=self.c.append
        def fault(stage,pin):
            if stage=='after_commit': raise OSError('fixture')
        with patch.object(self.c,'append',side_effect=lambda root,cmd:original(root,cmd,_fault=fault)):
            with self.assertRaises(OSError): self.step()
        self.assertTrue(self.stop.is_set())
        self.c.reconcile_committed(reviewed=True)
        t,r=self.recover()
        self.assertEqual(latest(t/NAMES[0])[1][KEY]['items'],[])
        self.assertFalse(self.calls)
    def test_no_effect_cannot_delete_other_head(self):
        first=self.add(50); second=self.add(50,'B-USDT'); old=self.w.current()
        # Remove the head AND the unrelated tail. An empty FIFO is locally
        # well-formed, but not an exact single-head completion.
        raw=self.cp.verify()[1]
        raw[KEY]['items'].clear()
        self.cp.local.save(raw)
        with self.assertRaisesRegex(LedgerError,'only exact terminal FIFO head may be consumed'):
            self.c.append(self.root,dict(kind='complete',epoch=1,token='a'*64,entry_id=1,operations=[],snapshot_digest=old.digest))
        self.assertEqual(self.w.current(),old)
        target,_=self.recover()
        self.assertEqual(latest(target/NAMES[0])[1][KEY]['items'],[first,second])
        self.assertEqual(latest(target/NAMES[0])[1][KEY]['next_id'],3)
    def test_local_tail_deletion_rejected_before_commit(self):
        from signal_outbox import OutboxError
        first=self.add(50); second=self.add(50,'B-USDT'); old=self.w.current()
        raw=self.cp.verify()[1]; raw[KEY]['items'].pop(1)
        with self.assertRaisesRegex(OutboxError,'Outbox tail does not match sequence'):
            self.cp.local.save(raw)
        self.assertEqual(self.w.current(),old)
        target,_=self.recover()
        self.assertEqual(latest(target/NAMES[0])[1][KEY]['items'],[first,second])
    def test_reversal_does_not_erase_old_receipts_on_timeout(self):
        self.add(4); self.step(); self.add(99)
        def fail(m,p): raise TimeoutError('fixture')
        with self.assertRaises(Exception): self.step(fail)
        _,r=self.recover()
        self.assertEqual(len(r['acknowledged']),4)
        self.assertEqual(len(r['uncertain']),2)
    def test_previous_scope_rejected(self):
        with self.assertRaises(LedgerError):
            ReceiverIntegrationLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True).inspect(self.w.current().ledger)

if __name__=='__main__': unittest.main(verbosity=2)
