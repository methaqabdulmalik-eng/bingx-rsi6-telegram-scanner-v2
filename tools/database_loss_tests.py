"""F.7-FINAL full PostgreSQL database-loss recovery, isolated only."""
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
import psycopg2
from psycopg2 import sql
from database_backup_fixture import BackupFixtureLedger,FixtureArchive,restore_database
import database_backup_fixture as backup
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

class DatabaseLossTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.base=Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root=self.base/'runner'; self.root.mkdir(); initialize(self.root,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10); self.key=Ed25519PrivateKey.generate()
        self.reject_key=Ed25519PrivateKey.generate()
        self.source_name,self.source_admin,self.source_client=self.new_database()
        self.archive_dir=self.base/'archive'; self.archive_dir.mkdir(mode=0o700)
        self.archive=FixtureArchive(self.archive_dir,self.scope,b'Z'*32,synthetic_only=True)
        self.v=self.adapter(self.source_client)
        p=self.v.bootstrap_checkpoint(self.root,self.source_admin,reviewed=True)
        self.w=IndependentPinWitness.create(self.base/'pin.db',self.scope,bytes(reversed(range(32))),p,reviewed=True,synthetic_only=True)
        self.c=WitnessedRecovery(self.v,self.w,synthetic_only=True)
        proc=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])
        def cleanup():
            if proc.poll() is None: proc.terminate()
            proc.wait(timeout=5)
        self.addCleanup(cleanup)
        self.proc=proc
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
    def drop_database(self,name):
        if not name.startswith('f7loss_'): raise AssertionError('nonfixture database')
        db=admin()
        try:
            db.autocommit=True
            with db.cursor() as cur: cur.execute(sql.SQL('DROP DATABASE IF EXISTS {}').format(sql.Identifier(name)))
        finally: db.close()
    def new_database(self):
        name='f7loss_'+secrets.token_hex(8)
        db=admin()
        try:
            db.autocommit=True
            with db.cursor() as cur: cur.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(name)))
        finally: db.close()
        self.addCleanup(self.drop_database,name)
        def connect(role):
            return psycopg2.connect(host='/tmp/f63sock',dbname=name,user=role,connect_timeout=3)
        a=lambda:connect('postgres'); c=lambda:connect('f63_adapter')
        db=a()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute(Path('docs/postgresql_contract.sql').read_text())
                    cur.execute('GRANT USAGE ON SCHEMA f63_candidate TO f63_adapter; GRANT SELECT ON f63_candidate.head,f63_candidate.event TO f63_adapter; GRANT INSERT ON f63_candidate.event TO f63_adapter; GRANT UPDATE(revision,digest) ON f63_candidate.head TO f63_adapter;')
                    for p in ('docs/postgresql_checkpoint_fixture.sql','docs/postgresql_receipt_fixture.sql','docs/postgresql_incremental_fixture.sql'):
                        cur.execute(Path(p).read_text())
        finally: db.close()
        return name,a,c
    def adapter(self,connect,*,recovery_only=False,archive=None):
        return BackupFixtureLedger(connect,self.scope,STORE_KEY,self.key.public_key(),self.reject_key.public_key(),
                                   archive or self.archive,recovery_only=recovery_only,synthetic_only=True)
    def target(self):
        _,a,c=self.new_database()
        return self.adapter(c,recovery_only=True),a
    def assert_empty(self,a):
        db=a()
        try:
            with db.cursor() as cur:
                for table,_,_,_ in backup.TABLES:
                    cur.execute('SELECT count(*) FROM f63_candidate.'+table)
                    self.assertEqual(cur.fetchone()[0],0)
        finally: db.close()
    def test_total_database_and_workspace_loss_exact_restore(self):
        self.add(4); self.step()
        m=self.manual(); m.ingest([self.update(9)]); m.run_one()
        self.add(99,'B-USDT')
        pin=self.w.current(); before=self.v.inspect(pin.ledger)
        files={n:(self.root/n).read_bytes() for n in NAMES}
        self.proc.terminate(); self.proc.wait(timeout=5)
        self.drop_database(self.source_name)
        shutil.rmtree(self.root)
        with self.assertRaises(psycopg2.OperationalError): self.source_client()
        target,a=self.target()
        result=restore_database(target,a,self.w,pin,reviewed=True)
        self.assertFalse(result['authorized_to_send'])
        self.assertEqual(target.inspect(pin.ledger),before)
        t=self.base/'restored'; t.mkdir()
        evidence=WitnessedRecovery(target,self.w,synthetic_only=True).recover(t,reviewed=True)
        self.assertEqual({n:(t/n).read_bytes() for n in NAMES},files)
        self.assertEqual(len(evidence['acknowledged']),6)
        self.assertEqual(len(latest(t/NAMES[0])[1][KEY]['items']),1)
        with self.assertRaisesRegex(LedgerError,'not an active runtime'):
            WitnessedRecovery(target,self.w,synthetic_only=True).append(t,dict(kind='release',epoch=1,token='a'*64,reviewed=True))
        self.forbidden.assert_not_called()
    def test_unresolved_send_preserved_after_database_loss(self):
        self.add(4)
        def timeout(m,p): raise TimeoutError('fixture')
        with self.assertRaises(Exception): self.step(timeout)
        pin=self.w.current(); self.drop_database(self.source_name)
        target,a=self.target(); result=restore_database(target,a,self.w,pin,reviewed=True)
        self.assertEqual(sum(r['status']=='exposed' for r in result['operations'].values()),2)
        self.assertFalse(result['authorized_to_send'])
    def test_stale_backup_rejected(self):
        old=self.w.current(); self.add(50)
        target,a=self.target()
        with self.assertRaisesRegex(LedgerError,'stale or unconfirmed'):
            restore_database(target,a,self.w,old,reviewed=True)
        self.assert_empty(a)
    def test_pending_commit_never_selects_precommit_archive(self):
        old=self.w.current(); original=self.c.append
        def fault(stage,pin):
            if stage=='before_commit': raise OSError('fixture before commit')
        with patch.object(self.c,'append',side_effect=lambda root,cmd:original(root,cmd,_fault=fault)):
            with self.assertRaises(OSError): self.add(4)
        current,pending=self.w.evidence()
        self.assertEqual(current,old); self.assertIsNotNone(pending)
        self.assertTrue(self.archive.path(pending).exists())
        target,a=self.target()
        with self.assertRaisesRegex(LedgerError,'unresolved witness'):
            restore_database(target,a,self.w,pending,reviewed=True)
        self.assert_empty(a)
    def test_archive_failure_prevents_commit_and_send(self):
        self.add(4); old=self.w.current()
        with patch.object(self.archive,'_write',side_effect=OSError('fixture archive offline')):
            with self.assertRaises(Exception): self.step()
        self.assertEqual(self.calls,[])
        self.assertEqual(self.w.current(),old)
        self.assertEqual(self.v.inspect(old.ledger)['operations'],{})
        self.assertTrue(self.stop.is_set())
    def test_corrupt_archive_refused_before_insert(self):
        pin=self.w.current(); p=self.archive.path(pin)
        data=bytearray(p.read_bytes()); data[-1]^=1; p.write_bytes(data)
        target,a=self.target()
        with self.assertRaisesRegex(LedgerError,'backup authentication failed'):
            restore_database(target,a,self.w,pin,reviewed=True)
        self.assert_empty(a)
    def test_nonempty_target_rejected_without_overwrite(self):
        pin=self.w.current(); target,a=self.target()
        restore_database(target,a,self.w,pin,reviewed=True)
        before=target.inspect(pin.ledger)
        with self.assertRaisesRegex(LedgerError,'target not empty'):
            restore_database(target,a,self.w,pin,reviewed=True)
        self.assertEqual(target.inspect(pin.ledger),before)
    def test_wrong_archive_key_refused(self):
        pin=self.w.current(); _,a,c=self.new_database()
        wrong=FixtureArchive(self.archive_dir,self.scope,b'Y'*32,synthetic_only=True)
        target=self.adapter(c,recovery_only=True,archive=wrong)
        with self.assertRaisesRegex(LedgerError,'backup authentication failed'):
            restore_database(target,a,self.w,pin,reviewed=True)
        self.assert_empty(a)
    def test_archive_capacity_failure_rolls_back(self):
        old=self.w.current()
        size=sum(p.stat().st_size for p in self.archive_dir.iterdir())
        with patch.object(backup,'MAX_DIRECTORY',size):
            with self.assertRaisesRegex(LedgerError,'directory capacity exhausted'): self.add(4)
        self.assertEqual(self.w.current(),old)
        self.assertEqual(self.v.inspect(old.ledger)['operations'],{})
    def test_restoration_requires_explicit_review_and_isolated_target(self):
        pin=self.w.current(); target,a=self.target()
        with self.assertRaises(LedgerError): restore_database(target,a,self.w,pin)
        with self.assertRaises(LedgerError): restore_database(self.v,self.source_admin,self.w,pin,reviewed=True)
        self.assert_empty(a)
    def test_latest_commit_lost_reply_blocks_until_reconciled(self):
        original=self.c.append
        def fault(stage,pin):
            if stage=='after_commit': raise OSError('fixture lost response')
        with patch.object(self.c,'append',side_effect=lambda root,cmd:original(root,cmd,_fault=fault)):
            with self.assertRaises(OSError): self.add(50)
        _,pending=self.w.evidence()
        target,a=self.target()
        with self.assertRaises(LedgerError): restore_database(target,a,self.w,pending,reviewed=True)
        self.c.reconcile_committed(reviewed=True)
        self.drop_database(self.source_name)
        result=restore_database(target,a,self.w,pending,reviewed=True)
        self.assertEqual(result['revision'],pending.ledger.revision)

if __name__=='__main__': unittest.main(verbosity=2)
