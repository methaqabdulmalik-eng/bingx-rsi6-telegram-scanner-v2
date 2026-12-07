"""F.7c.5.4.6a real DROP DATABASE drill, disposable local fixture only.

The witness and backup store remain on the same PostgreSQL server.
Only databases provisioned by this test are eligible for destruction.
No real project database, production credentials, external network,
or authorization to activate a second restored target.
"""
import json
import re
import shutil
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import psycopg2
from psycopg2 import sql
from tools import database_activation_tests as activation
from tools import incremental_backup_tests as incremental
from tools.postgres_tests import admin,SOCKET
from tools.global_pin_witness_tests import observer
from tools.admission_tests import observation
from tools.manual_admission_tests import update
from delta_ledger import LedgerError
from segmented_fixture_ledger import SegmentedFixtureLedger
from database_activation_fixture import activate,open_target
from database_fence_fixture import db_identity,fence_view
from automatic_backup_fixture import enroll_backup,bind_backup,manifest_view
from global_pin_witness_fixture import GlobalPinWitness
from incremental_backup_fixture import recover_full
from segmented_backup_fixture import _open_bundle
from segmented_restore_fixture import audit_restored
from mandatory_witness_fixture import bind
from rotating_segment_ledger import rotate

NEW=activation.NEW

class LossTests(unittest.TestCase):
    tearDown=activation.ActivationTests.tearDown
    alert=activation.ActivationTests.alert
    export=activation.ActivationTests.export
    save=activation.ActivationTests.save
    path=activation.ActivationTests.path
    checkpoint=activation.ActivationTests.checkpoint
    admit=activation.ActivationTests.admit
    settled=activation.ActivationTests.settled
    segment=activation.ActivationTests.segment
    ready=activation.ActivationTests.ready
    turn=activation.ActivationTests.turn
    reopen=activation.ActivationTests.reopen
    guarded=activation.ActivationTests.guarded
    setup_witness=activation.ActivationTests.setup_witness
    mandatory=activation.ActivationTests.mandatory
    args=activation.ActivationTests.args
    bundle=activation.ActivationTests.bundle
    restore=activation.ActivationTests.restore
    transfer=activation.ActivationTests.transfer
    child=activation.ActivationTests.child
    stop=staticmethod(activation.ActivationTests.stop)
    staged=activation.ActivationTests.staged
    binding=incremental.IncrementalTests.binding

    @staticmethod
    def assert_local(cur):
        cur.execute("SELECT current_database(),current_user,inet_server_addr() IS NULL,current_setting('data_directory')")
        if cur.fetchone()!=('postgres','postgres',True,'/tmp/f63data'):
            raise LedgerError('destructive drill requires exact local disposable server')

    def setUp(self):
        db=admin()
        try:
            with db.cursor() as cur: self.assert_local(cur)
        finally: db.close()
        activation.ActivationTests.setUp(self)
        self.created={}

    def target(self):
        t,s=activation.ActivationTests.target(self)
        with t.tx() as cur:
            identity=db_identity(cur)
        self.created[t.name]=identity[1]
        return t,s

    def drop_test_db(self,name):
        # Cleanup is idempotent after deliberate source loss. Never force
        # disconnect sessions or delete a database with a reused name/OID.
        if not re.fullmatch(r'f75_restore_[0-9a-f]{20}',name) or name not in self.created:
            raise LedgerError('unregistered disposable database')
        db=admin()
        try:
            db.autocommit=True
            with db.cursor() as cur:
                self.assert_local(cur)
                cur.execute('SELECT oid::bigint FROM pg_database WHERE datname=%s',(name,))
                row=cur.fetchone()
                if row is None: return
                if row[0]!=self.created[name]:
                    raise LedgerError('disposable database identity changed')
                cur.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(name)))
        finally: db.close()

    def active_source(self):
        cp,original,p,v,data,t,s,old,new=self.staged()
        expiry=original.inspect(p)['expiry']
        self.stop(old.process)
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry):
            w,q=activate(data,v,t,s,*self.args(),old,new,NEW,120000,reviewed=True)
            b=self.binding(v)
            enroll_backup(w,q,v,b,reviewed=True)
        return original,p,w,q,v,b,t,s,new,expiry

    def lose(self,w,p,v,t,s,new):
        self.stop(new.process)
        f=fence_view(v)
        with t.tx() as cur:
            identity=db_identity(cur)
            if (identity!=f['target'] or f['status']!='activated'
                    or identity[0]!=t.name or identity[1]!=self.created.get(t.name)):
                raise LedgerError('only activated disposable source may be lost')
            cur.execute('SELECT revision,digest FROM f73_fixture.head WHERE scope=%s',(self.scope,))
            if cur.fetchone()!=(p.revision,p.digest):
                raise LedgerError('disposable source pin differs')
            cur.execute('SELECT count(*) FROM f73_fixture.head')
            if cur.fetchone()!=(1,): raise LedgerError('disposable source must contain exact scope')
        # Only the newly-created source DB and its temporary archive are
        # removed. Original seed DB and independent fixture store survive.
        root=self.root/t.name
        if s.root!=root or root.is_symlink() or root.resolve()!=root or root.parent!=self.root:
            raise LedgerError('unsafe disposable archive identity')
        self.drop_test_db(t.name)
        shutil.rmtree(root)
        self.assertFalse(root.exists())
        with self.assertRaises(psycopg2.OperationalError):
            db=t.connect()
            db.close()
        # Fresh runtime directory and fresh witness/backup adapter objects.
        self.runner=self.root/'fresh-recovery-runner'
        self.runner.mkdir(mode=0o700)
        fresh=GlobalPinWitness(observer,self.scope,b'W'*32,synthetic_only=True)
        backup=self.binding(fresh)
        bind_backup(fresh,backup,reviewed=True)
        return fresh,backup

    @staticmethod
    def views(w,p):
        return (w.fifo_view(p),w.manual_view(p),w.copy_view(p),w.confirmation_view(p),w.inspect(p))

    def reconstruct(self,fresh,b):
        full,report=recover_full(fresh,b,reviewed=True)
        t,s=self.target()
        result=self.restore(full,fresh,t,s)
        p=fresh.current()
        doc=_open_bundle(self.scope,p,full,self.reviewer.public_key(),b.key)
        restored=open_target(doc,t,s,*self.args()[:3],p)
        self.assertEqual(audit_restored(full,fresh,t,s,*self.args(),reviewed=True),result)
        self.assertFalse(result['authorized_to_activate'])
        self.assertFalse(result['authorized_to_send'])
        return restored,p,result,t,s

    def test_actual_database_and_archive_loss_exact_reconstruction(self):
        original,oldpin,w,p,v,b,t,s,new,at=self.active_source()
        old_views=self.views(original,oldpin)
        with patch.object(SegmentedFixtureLedger,'_now',return_value=at):
            p,_=w.admit(p,NEW,'b'*64,observation('LOSS-B-USDT',50),reviewed=True)
            r=rotate(w,p,self.reviewer,t.audit_connect,reviewed=True)
            z=w._witness_reopen(r)
            bind(z,r,v,reopen=w._witness_reopen,reviewed=True)
            p,_=z.admit(r,NEW,'c'*64,observation('LOSS-C-USDT',50),reviewed=True)
        before=self.views(z,p)
        manifest=manifest_view(v)
        f=fence_view(v)
        fresh,backup=self.lose(z,p,v,t,s,new)
        started=time.monotonic()
        recovered,q,report,target,store=self.reconstruct(fresh,backup)
        elapsed=round((time.monotonic()-started)*1000,3)
        self.assertEqual(q,p)
        self.assertEqual(self.views(recovered,q),before)
        self.assertEqual(self.views(original,oldpin),old_views)
        self.assertEqual(manifest_view(fresh),manifest)
        self.assertEqual(fence_view(fresh),f)
        self.assertEqual(report['rotations'],1)
        self.assertEqual(len(report['exact_rows']),9)
        self.assertEqual(report['settled_alerts'],1)
        self.assertEqual(report['manual_records'],1)
        bind(recovered,q,fresh,reviewed=True)
        with patch.object(SegmentedFixtureLedger,'_now',return_value=at):
            with self.assertRaisesRegex(LedgerError,'writer fenced'):
                recovered.admit(q,NEW,'d'*64,observation('LOSS-D-USDT',50),reviewed=True)
        self.assertEqual(fresh.current(),q)
        print('F75_LOSS_METRICS '+json.dumps(dict(
            source_database_dropped=True,source_archive_removed=True,
            restored_revision=q.revision,confirmed_revision_loss=0,
            exact_tables=len(report['exact_rows']),rotations=report['rotations'],
            pending_alerts=report['pending_alerts'],manual_records=report['manual_records'],
            settled_alerts=report['settled_alerts'],reconstruction_ms=elapsed,
            physical_independence=False,authorized_to_activate=False,
            authorized_to_send=False),sort_keys=True),flush=True)

    def test_pending_primary_loss_blocks_fallback(self):
        original,oldpin,w,p,v,b,t,s,new,at=self.active_source()
        last,_=recover_full(v,b,reviewed=True)
        with patch.object(SegmentedFixtureLedger,'_now',return_value=at):
            with patch.object(b,'save_locked',side_effect=OSError('backup unavailable')):
                with self.assertRaises(OSError):
                    w.admit(p,NEW,'b'*64,observation('LOSS-PENDING-USDT',50),reviewed=True)
        old,pending,config=v.evidence()
        self.assertEqual(old,p)
        self.assertIsNotNone(pending)
        fresh,backup=self.lose(w,pending,v,t,s,new)
        self.assertEqual(fresh.evidence(),(old,pending,config))
        with self.assertRaisesRegex(LedgerError,'pending witness'):
            recover_full(fresh,backup,reviewed=True)
        target,store=self.target()
        with self.assertRaisesRegex(LedgerError,'pending witness'):
            self.restore(last,fresh,target,store)
        with target.tx() as cur:
            cur.execute('SELECT count(*) FROM f73_fixture.head')
            self.assertEqual(cur.fetchone(),(0,))
        self.assertEqual(fresh.evidence(),(old,pending,config))

    def test_exposed_manual_copy_preserved_without_replay(self):
        original,oldpin,w,p,v,b,t,s,new,at=self.active_source()
        with patch.object(SegmentedFixtureLedger,'_now',return_value=at):
            p,_=w.ingest_manual(p,NEW,self.signer,[update(2,12)],reviewed=True)
            cmd=w.next_copy(p,NEW)[0]
            p=w.append(p,cmd)
            p=w.append(p,dict({k:cmd[k] for k in ('kind','action','epoch','token','op')},phase='expose'))
        before=self.views(w,p)
        fresh,backup=self.lose(w,p,v,t,s,new)
        recovered,q,report,target,store=self.reconstruct(fresh,backup)
        self.assertEqual(q,p)
        self.assertEqual(self.views(recovered,q),before)
        self.assertIn('active_manual_copy',report['unresolved'])
        self.assertIn('unresolved_manual_record',report['unresolved'])
        self.assertFalse(report['authorized_to_activate'])
        self.assertFalse(report['authorized_to_send'])
        # Even a correctly rebound old owner cannot mutate the newly
        # restored target because its identity is not the active fence.
        bind(recovered,q,fresh,reviewed=True)
        with patch.object(SegmentedFixtureLedger,'_now',return_value=at):
            with self.assertRaises(LedgerError):
                recovered.admit(q,NEW,'b'*64,observation('LOSS-NEW-USDT',50),reviewed=True)
        self.assertEqual(fresh.current(),q)

    def uncertain_copy_for_review(self,w,p):
        from attempt_postgres_ledger import evidence_body
        from uncertainty_review_fixture import review_inventory
        p,_=w.ingest_manual(p,NEW,self.signer,[update(2,12)],reviewed=True)
        cmd=w.next_copy(p,NEW)[0]
        p=w.append(p,cmd)
        common={k:cmd[k] for k in ('kind','action','epoch','token','op')}
        p=w.append(p,dict(common,phase='expose'))
        unknown=dict(common,phase='unknown',outcome=dict(kind='unknown',receipts=[]))
        unknown['signature']=self.signer.sign(evidence_body(self.scope,p,unknown)).hex()
        p=w.append(p,unknown)
        self.assertIsNone(w.next_copy(p,NEW))
        rows=review_inventory(w,p,reviewed=True)['rows']
        copies=[r for r in rows if r['kind']=='copy' and r['phase']=='unknown']
        self.assertEqual(len(copies),1)
        return p,copies[0]

    def record_copy_retention(self,w,p,row,**kw):
        from delta_ledger import sha
        from uncertainty_disposition_fixture import record_retention
        return record_retention(w,p,NEW,row,sha(b'fixture review note'),self.reviewer,
                                reviewed=True,**kw)

    def test_signed_review_survives_actual_database_and_archive_loss(self):
        from uncertainty_disposition_fixture import disposition_view
        from uncertainty_review_fixture import review_inventory
        original,oldpin,w,p,v,b,t,s,new,at=self.active_source()
        with patch.object(SegmentedFixtureLedger,'_now',return_value=at):
            p,row=self.uncertain_copy_for_review(w,p)
            before=self.views(w,p)
            q=self.record_copy_retention(w,p,row)
        self.assertEqual(self.views(w,q),before)
        self.assertEqual(v.current(),q)
        decisions=disposition_view(w,q,reviewed=True)
        inventory=review_inventory(w,q,reviewed=True)
        self.assertEqual(len(decisions['reviews']),1)
        fresh,backup=self.lose(w,q,v,t,s,new)
        recovered,r,report,target,store=self.reconstruct(fresh,backup)
        self.assertEqual(q,r)
        self.assertEqual(self.views(recovered,r),before)
        self.assertEqual(disposition_view(recovered,r,reviewed=True),decisions)
        self.assertEqual(review_inventory(recovered,r,reviewed=True),inventory)
        self.assertFalse(report['authorized_to_send'])
        self.assertFalse(report['authorized_to_activate'])

    def test_signed_review_lost_reply_confirms_exact_commit_without_duplicate(self):
        from uncertainty_disposition_fixture import disposition_view
        from uncertainty_review_fixture import review_inventory
        original,oldpin,w,p,v,b,t,s,new,at=self.active_source()
        def lost(stage,pin):
            if stage=='after_commit': raise OSError('lost review commit reply')
        with patch.object(SegmentedFixtureLedger,'_now',return_value=at):
            p,row=self.uncertain_copy_for_review(w,p)
            before=self.views(w,p)
            with self.assertRaises(OSError):
                self.record_copy_retention(w,p,row,_fault=lost)
            old,q,_=v.evidence()
            self.assertEqual(old,p)
            self.assertIsNotNone(q)
            with self.assertRaisesRegex(LedgerError,'pending witness'):
                recover_full(v,b,reviewed=True)
            with self.assertRaises(LedgerError):
                self.record_copy_retention(w,p,row)
            self.assertEqual(v.confirm(w,q,reviewed=True),q)
            self.assertEqual(v.current(),q)
            with self.assertRaises(LedgerError):
                self.record_copy_retention(w,q,row)
            self.assertIsNone(w.next_copy(q,NEW))
        self.assertEqual(self.views(w,q),before)
        self.assertEqual(len(disposition_view(w,q,reviewed=True)['reviews']),1)
        self.assertIn(row,review_inventory(w,q,reviewed=True)['rows'])
        full,report=recover_full(v,b,reviewed=True)
        self.assertEqual(report['revision'],q.revision)
        target,store=self.target()
        restored=self.restore(full,v,target,store)
        doc=_open_bundle(self.scope,q,full,self.reviewer.public_key(),b.key)
        recovered=open_target(doc,target,store,*self.args()[:3],q)
        self.assertEqual(disposition_view(recovered,q,reviewed=True),
                         disposition_view(w,q,reviewed=True))
        self.assertFalse(restored['authorized_to_send'])

    def test_pending_signed_review_source_loss_blocks_older_backup(self):
        original,oldpin,w,p,v,b,t,s,new,at=self.active_source()
        def lost(stage,pin):
            if stage=='after_commit': raise OSError('lost review commit reply')
        with patch.object(SegmentedFixtureLedger,'_now',return_value=at):
            p,row=self.uncertain_copy_for_review(w,p)
            last,_=recover_full(v,b,reviewed=True)
            with self.assertRaises(OSError):
                self.record_copy_retention(w,p,row,_fault=lost)
        old,q,config=v.evidence()
        self.assertEqual(old,p)
        self.assertIsNotNone(q)
        fresh,backup=self.lose(w,q,v,t,s,new)
        self.assertEqual(fresh.evidence(),(old,q,config))
        with self.assertRaisesRegex(LedgerError,'pending witness'):
            recover_full(fresh,backup,reviewed=True)
        target,store=self.target()
        with self.assertRaisesRegex(LedgerError,'pending witness'):
            self.restore(last,fresh,target,store)
        with target.tx() as cur:
            cur.execute('SELECT count(*) FROM f73_fixture.head')
            self.assertEqual(cur.fetchone(),(0,))
        self.assertEqual(fresh.evidence(),(old,q,config))

if __name__=='__main__': unittest.main(verbosity=2)
