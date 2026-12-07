"""F.7-FINAL incremental encrypted checkpoint integration tests."""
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
from incremental_checkpoint_fixture import IncrementalFixtureLedger,audit_inventory
import incremental_checkpoint_fixture as inc
import json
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

class IncrementalFixtureTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.base=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root=self.base/'runner'; self.root.mkdir(); initialize(self.root,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10); self.key=Ed25519PrivateKey.generate()
        self.reject_key=Ed25519PrivateKey.generate()
        self.v=IncrementalFixtureLedger(client,self.scope,STORE_KEY,self.key.public_key(),self.reject_key.public_key(),synthetic_only=True)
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
    def test_mixed_workload_savings_and_exact_restore(self):
        self.add(4); self.step()
        m=self.manual(); m.ingest([self.update(9)]); m.run_one()
        self.add(50); self.step()
        report=audit_inventory(self.cp)
        self.assertEqual(report['snapshots'],report['revision']+1)
        self.assertGreaterEqual(report['savings_percent'],30)
        self.assertFalse(report['near_capacity'])
        print('F7_INCREMENTAL_USAGE '+json.dumps(report,sort_keys=True),flush=True)
        files={n:(self.root/n).read_bytes() for n in NAMES}
        shutil.rmtree(self.root)
        t,r=self.recover()
        self.assertEqual({n:(t/n).read_bytes() for n in NAMES},files)
        self.assertEqual(len(r['acknowledged']),6)
    def test_unchanged_files_reuse_chunks_across_claim_and_exposure(self):
        initial=audit_inventory(self.cp)
        self.assertEqual(initial['snapshots'],2)
        self.assertLess(initial['unique_chunks'],8)
        self.add(4)
        def provider(method,p):
            report=audit_inventory(self.cp)
            self.assertGreater(report['snapshots'],2)
            return self.transport(method,p)
        self.step(provider)
        self.forbidden.assert_not_called()
    def test_large_manual_file_splits_chunks(self):
        m=self.manual()
        m.ingest([self.update(i) for i in range(1,61)])
        report=audit_inventory(self.cp)
        with self.v._tx() as cur:
            pin=self.w.current()
            cur.execute('SELECT blob FROM f63_candidate.snapshot WHERE scope=%s AND revision=%s',(self.scope,pin.ledger.revision))
            manifest,_=self.v.checkpoint._manifest(pin,cur.fetchone()[0])
            self.assertGreater(len(manifest['files'][NAMES[2]]),1)
        t,r=self.recover()
        self.assertEqual(len(latest(t/NAMES[2])[1]['manual']['records']),60)
    def _latest_chunk(self):
        with self.v._tx() as cur:
            pin=self.w.current()
            cur.execute('SELECT blob FROM f63_candidate.snapshot WHERE scope=%s AND revision=%s',(self.scope,pin.ledger.revision))
            _,ids=self.v.checkpoint._manifest(pin,cur.fetchone()[0])
            return sorted(ids)[0]
    def _damage(self,sql,args):
        db=admin()
        try:
            with db:
                with db.cursor() as cur: cur.execute(sql,args)
        finally: db.close()
    def test_chunk_tampering_refused(self):
        self.add(4); cid=self._latest_chunk()
        self._damage('UPDATE f63_candidate.snapshot_chunk SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s AND chunk_id=%s',(self.scope,cid))
        with self.assertRaises(LedgerError): self.recover()
    def test_missing_chunk_refused(self):
        self.add(4); cid=self._latest_chunk()
        self._damage('DELETE FROM f63_candidate.snapshot_chunk WHERE scope=%s AND chunk_id=%s',(self.scope,cid))
        with self.assertRaises(LedgerError): self.recover()
    def test_historical_manifest_tampering_refused(self):
        self.add(4); self.step()
        # The original pre-completion snapshot is required by strict receipt replay.
        state=self.v.inspect(self.w.current().ledger)
        rev=state['completed']['1']['revision']
        self._damage('UPDATE f63_candidate.snapshot SET blob=set_byte(blob,4,get_byte(blob,4)#1) WHERE scope=%s AND revision=%s',(self.scope,rev))
        with self.assertRaises(LedgerError): self.recover()
    def test_inventory_verifies_genesis_even_if_not_needed_for_head(self):
        self.add(50); self.step()
        self._damage('UPDATE f63_candidate.snapshot SET blob=set_byte(blob,4,get_byte(blob,4)#1) WHERE scope=%s AND revision=0',(self.scope,))
        with self.assertRaises(LedgerError): audit_inventory(self.cp)
    def test_capacity_rollback_preserves_prior_pin_and_no_orphans(self):
        old=self.w.current(); before=audit_inventory(self.cp)
        with patch.object(inc,'MAX_SNAPSHOT_TOTAL',before['snapshot_bytes']):
            with self.assertRaisesRegex(LedgerError,'incremental snapshot capacity exhausted'):
                self.add(4)
        self.assertEqual(self.w.current(),old)
        t,r=self.recover()
        self.assertNotIn(KEY,latest(t/NAMES[0])[1])
        with self.v._tx() as cur:
            cur.execute('SELECT count(*) FROM f63_candidate.snapshot_chunk WHERE scope=%s',(self.scope,))
            self.assertEqual(cur.fetchone()[0],before['unique_chunks'])
    def test_lost_reply_reconciles_exact_manifest(self):
        original=self.c.append
        def fault(stage,pin):
            if stage=='after_commit': raise OSError('fixture lost reply')
        with patch.object(self.c,'append',side_effect=lambda root,cmd:original(root,cmd,_fault=fault)):
            with self.assertRaises(OSError): self.add(4)
        with self.assertRaises(LedgerError): self.w.current()
        self.c.reconcile_committed(reviewed=True)
        t,r=self.recover()
        self.assertEqual(len(latest(t/NAMES[0])[1][KEY]['items']),1)
    def test_previous_format_reader_rejected(self):
        with self.assertRaises(LedgerError):
            FinalFixtureLedger(client,self.scope,STORE_KEY,self.key.public_key(),self.reject_key.public_key(),synthetic_only=True).inspect(self.w.current().ledger)
    def test_legacy_usage_report_cannot_undercount_chunks(self):
        with self.assertRaisesRegex(LedgerError,'format-specific inventory'):
            usage_report(self.cp)
    def test_adapter_cannot_delete_chunks(self):
        import psycopg2
        cid=self._latest_chunk()
        db=client()
        try:
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with db:
                    with db.cursor() as cur:
                        cur.execute('DELETE FROM f63_candidate.snapshot_chunk WHERE scope=%s AND chunk_id=%s',(self.scope,cid))
        finally: db.close()
        self.recover()

if __name__=='__main__': unittest.main(verbosity=2)
