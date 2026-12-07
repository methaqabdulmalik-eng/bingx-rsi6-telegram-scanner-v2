"""Real PostgreSQL fresh database reconstruction; no live activation."""
import json
import secrets
import unittest
from pathlib import Path
from unittest.mock import patch
import psycopg2
from psycopg2 import sql
from tools import segmented_backup_tests as baseline
from tools.postgres_tests import admin,SOCKET,KEY
from tools.dynamic_fifo_tests import TOKEN
from delta_ledger import LedgerError
from cold_archive_store import ColdArchiveStore
from mandatory_witness_fixture import bind
from segmented_restore_fixture import QuarantinedTarget,restore_backup,audit_restored

class RestoreTests(unittest.TestCase):
    setUp=baseline.BackupTests.setUp
    tearDown=baseline.BackupTests.tearDown
    alert=baseline.BackupTests.alert
    export=baseline.BackupTests.export
    save=baseline.BackupTests.save
    path=baseline.BackupTests.path
    checkpoint=baseline.BackupTests.checkpoint
    admit=baseline.BackupTests.admit
    settled=baseline.BackupTests.settled
    segment=baseline.BackupTests.segment
    ready=baseline.BackupTests.ready
    turn=baseline.BackupTests.turn
    reopen=baseline.BackupTests.reopen
    guarded=baseline.BackupTests.guarded
    setup_witness=baseline.BackupTests.setup_witness
    mandatory=baseline.BackupTests.mandatory
    args=baseline.BackupTests.args
    bundle=baseline.BackupTests.bundle

    def drop_test_db(self,name):
        db=admin()
        try:
            db.autocommit=True
            with db.cursor() as cur:
                cur.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(name)))
        finally: db.close()

    def target(self):
        name='f75_restore_'+secrets.token_hex(10)
        db=admin()
        try:
            db.autocommit=True
            with db.cursor() as cur:
                cur.execute(sql.SQL('CREATE DATABASE {} TEMPLATE template0').format(sql.Identifier(name)))
                self.addCleanup(self.drop_test_db,name)
                cur.execute(sql.SQL('REVOKE CONNECT ON DATABASE {} FROM PUBLIC,f63_adapter,f63_outsider,f75_observer,f75_backup_writer').format(sql.Identifier(name)))
        finally: db.close()
        def connect():
            return psycopg2.connect(host=SOCKET,dbname=name,user='postgres',connect_timeout=3)
        db=connect()
        try:
            with db:
                with db.cursor() as cur:
                    for path in ('docs/postgresql_contract.sql','docs/postgresql_segment_fixture.sql',
                                 'docs/postgresql_rotation_fixture.sql','docs/postgresql_restore_fixture.sql'):
                        cur.execute(Path(path).read_text())
        finally: db.close()
        root=self.root/name; root.mkdir(mode=0o700)
        store=ColdArchiveStore(root,self.runner,synthetic_only=True)
        return QuarantinedTarget(connect,name,synthetic_only=True),store

    def snapshot(self):
        cp,w,p,v=self.mandatory()
        q,_=self.admit(w,p,1)
        r=self.turn(w,q); z=self.reopen(cp,r)
        bind(z,r,v,reviewed=True)
        end,_=self.admit(z,r,2)
        return z,end,v,self.bundle(z,end,v)

    def restore(self,data,v,t,s,**kw):
        return restore_backup(data,v,t,s,*self.args(),reviewed=True,**kw)

    def counts(self,t):
        with t.tx() as cur:
            cur.execute('SELECT count(*) FROM f75_restore.stage')
            stage=cur.fetchone()[0]
            cur.execute('SELECT count(*) FROM f73_fixture.head')
            return stage,cur.fetchone()[0]

    def test_fresh_database_exact_history_and_source_unchanged(self):
        w,p,v,data=self.snapshot(); t,s=self.target()
        before=w.fifo_view(p); manual=w.manual_view(p)
        with patch.object(w,'connect',side_effect=OSError('source unavailable')), patch.object(w._store,'load',side_effect=OSError('source archive unavailable')):
            result=self.restore(data,v,t,s)
        self.assertEqual(result['revision'],p.revision)
        self.assertEqual(result['rotations'],1)
        self.assertEqual(result['segment_events'],2)
        self.assertEqual(result['original_events'],w._base.revision)
        self.assertEqual(result['pending_alerts'],len(before['queue']['items']))
        self.assertFalse(result['authorized_to_activate'])
        self.assertEqual(w.fifo_view(p),before)
        self.assertEqual(w.manual_view(p),manual)
        self.assertEqual(v.current(),p)
        self.assertEqual(audit_restored(data,v,t,s,*self.args(),reviewed=True),result)
        print('F75_RESTORE_METRICS '+json.dumps(result,sort_keys=True),flush=True)

    def test_no_application_login_or_overwrite(self):
        w,p,v,data=self.snapshot(); t,s=self.target()
        self.restore(data,v,t,s)
        with self.assertRaisesRegex(LedgerError,'not empty'):
            self.restore(data,v,t,s)
        with self.assertRaises(psycopg2.OperationalError):
            psycopg2.connect(host=SOCKET,dbname=t.name,user='f63_adapter',connect_timeout=3)
        self.assertEqual(self.counts(t),(1,1))

    def test_rollback_and_exact_retry(self):
        w,p,v,data=self.snapshot(); t,s=self.target()
        def fail(stage,pin):
            if stage=='before_commit': raise OSError('restore rollback')
        with self.assertRaises(OSError): self.restore(data,v,t,s,_fault=fail)
        self.assertEqual(self.counts(t),(0,0))
        self.assertTrue(self.restore(data,v,t,s)['verified'])

    def test_lost_reply_requires_audit_not_reimport(self):
        w,p,v,data=self.snapshot(); t,s=self.target()
        def fail(stage,pin):
            if stage=='after_commit': raise OSError('restore reply lost')
        with self.assertRaises(OSError): self.restore(data,v,t,s,_fault=fail)
        self.assertEqual(self.counts(t),(1,1))
        with self.assertRaisesRegex(LedgerError,'not empty'): self.restore(data,v,t,s)
        self.assertTrue(audit_restored(data,v,t,s,*self.args(),reviewed=True)['quarantined'])

    def test_stale_and_tampered_backup_never_imported(self):
        cp,w,p,v=self.mandatory(); t,s=self.target()
        old=self.bundle(w,p,v)
        q,_=self.admit(w,p,1)
        data=self.bundle(w,q,v)
        for bad in (old,data[:-1]+bytes([data[-1]^1])):
            with self.assertRaises(LedgerError): self.restore(bad,v,t,s)
        self.assertEqual(self.counts(t),(0,0))

    def test_restore_target_must_not_be_original_or_connectable(self):
        cp,w,p,v=self.mandatory(); data=self.bundle(w,p,v)
        t,s=self.target()
        wrong=QuarantinedTarget(admin,t.name,synthetic_only=True)
        with self.assertRaisesRegex(LedgerError,'wrong isolated'):
            self.restore(data,v,wrong,s)
        db=t.connect()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO f63_adapter').format(sql.Identifier(t.name)))
        finally: db.close()
        with self.assertRaisesRegex(LedgerError,'deny application'):
            self.restore(data,v,t,s)

    def test_tampered_restored_history_fails_reaudit(self):
        w,p,v,data=self.snapshot(); t,s=self.target()
        self.restore(data,v,t,s)
        with t.tx() as cur:
            cur.execute('UPDATE f73_fixture.event SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s',(self.scope,))
        with self.assertRaises(LedgerError):
            audit_restored(data,v,t,s,*self.args(),reviewed=True)
        self.assertEqual(v.current(),p)

if __name__=='__main__': unittest.main(verbosity=2)
