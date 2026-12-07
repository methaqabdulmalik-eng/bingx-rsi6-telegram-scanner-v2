"""Real isolated PG incremental backup chain and exact restore."""
import json
import unittest
from unittest.mock import patch
from tools import automatic_backup_tests as baseline
from tools import segmented_restore_tests as restores
from tools.postgres_tests import admin,KEY
from tools.global_pin_witness_tests import observer
from delta_ledger import LedgerError,sha
from global_pin_witness_fixture import GlobalPinWitness
from automatic_backup_fixture import BackupBinding,enroll_backup,bind_backup,manifest_view
from segmented_backup_store import BackupStore
from segmented_backup_fixture import verify_backup,_open_bundle
from incremental_backup_fixture import recover_full,apply_delta,make_delta
from mandatory_witness_fixture import bind
from segmented_restore_fixture import audit_restored

class IncrementalTests(unittest.TestCase):
    setUp=baseline.AutomaticTests.setUp
    tearDown=baseline.AutomaticTests.tearDown
    alert=baseline.AutomaticTests.alert
    export=baseline.AutomaticTests.export
    save=baseline.AutomaticTests.save
    path=baseline.AutomaticTests.path
    checkpoint=baseline.AutomaticTests.checkpoint
    admit=baseline.AutomaticTests.admit
    settled=baseline.AutomaticTests.settled
    segment=baseline.AutomaticTests.segment
    ready=baseline.AutomaticTests.ready
    turn=baseline.AutomaticTests.turn
    reopen=baseline.AutomaticTests.reopen
    guarded=baseline.AutomaticTests.guarded
    setup_witness=baseline.AutomaticTests.setup_witness
    mandatory=baseline.AutomaticTests.mandatory
    args=baseline.AutomaticTests.args
    bundle=baseline.AutomaticTests.bundle
    target=restores.RestoreTests.target
    drop_test_db=restores.RestoreTests.drop_test_db
    restore=restores.RestoreTests.restore

    def binding(self,v):
        normal=baseline.AutomaticTests.binding(self,v)
        return BackupBinding(normal.store,normal.ledger_key,normal.public_key,
                             normal.reviewer,normal.key,synthetic_only=True,incremental=True)

    def auto(self):
        return baseline.AutomaticTests.auto(self)

    def raw(self,b,p):
        with b.store._tx() as cur: return b.store._read(cur,p)

    def open(self,b,p):
        return _open_bundle(self.scope,p,self.raw(b,p),self.reviewer.public_key(),b.key)

    def test_incremental_append_rotation_and_exact_database_restore(self):
        cp,w,p,v,b=self.auto()
        full0=self.raw(b,p)
        q,_=self.admit(w,p,1)
        self.assertEqual(self.open(b,q)['version'],2)
        full1,_=recover_full(v,b,reviewed=True)
        r=self.turn(w,q)
        self.assertEqual(self.open(b,r)['version'],2)
        full2,_=recover_full(v,b,reviewed=True)
        z=self.reopen(cp,r); bind(z,r,v,reviewed=True)
        end,_=self.admit(z,r,2)
        with patch.object(z,'connect',side_effect=OSError('primary unavailable')):
            full3,report=recover_full(v,b,reviewed=True)
            target,store=self.target()
            result=self.restore(full3,v,target,store)
        self.assertEqual(report['chain_depth'],3)
        self.assertEqual(result['revision'],end.revision)
        self.assertEqual(result['rotations'],1)
        self.assertEqual(result['state_tag'],report['state_tag'])
        self.assertFalse(result['authorized_to_activate'])
        stored=sum(len(self.raw(b,k)) for k in (p,q,r,end))
        equivalent=sum(map(len,(full0,full1,full2,full3)))
        self.assertLess(stored,equivalent)
        print('F75_INCREMENTAL_METRICS '+json.dumps(dict(stored_bytes=stored,
              equivalent_full_bytes=equivalent,chain_depth=3,
              saving_pct=round(100*(equivalent-stored)/equivalent,2),
              revision=end.revision,authorized_to_send=False)),flush=True)

    def test_missing_ancestor_blocks_recovery_and_new_prepare(self):
        cp,w,p,v,b=self.auto(); q,_=self.admit(w,p,1)
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('DELETE FROM f75_backup.bundle WHERE scope=%s AND revision=%s',(self.scope,p.revision))
        finally: db.close()
        with self.assertRaisesRegex(LedgerError,'exact backup missing'): recover_full(v,b,reviewed=True)
        with self.assertRaises(LedgerError): self.admit(w,q,2)
        self.assertEqual(v.current(),q)

    def test_corrupt_ancestor_rejected(self):
        cp,w,p,v,b=self.auto(); q,_=self.admit(w,p,1)
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('UPDATE f75_backup.bundle SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s AND revision=%s',(self.scope,p.revision))
        finally: db.close()
        with self.assertRaisesRegex(LedgerError,'stored backup digest mismatch'): recover_full(v,b,reviewed=True)
        self.assertEqual(v.current(),q)

    def test_wrong_predecessor_and_duplicate_delta_rejected(self):
        cp,w,p,v,b=self.auto(); q,_=self.admit(w,p,1)
        base=self.open(b,p); delta=self.open(b,q); digest=sha(self.raw(b,p))
        for bad in (dict(delta,previous_sha='0'*64),dict(delta,previous=delta['pin']),
                    dict(delta,rotation=[1]),dict(delta,pin=[q.revision+1,q.digest])):
            with self.assertRaises(LedgerError): apply_delta(base,bad,digest)
        new=apply_delta(base,delta,digest)
        with self.assertRaises(LedgerError): apply_delta(new,delta,digest)

    def test_periodic_full_snapshot_retains_all_prior_rows(self):
        cp,w,p,v,b=self.auto()
        with patch('incremental_backup_fixture.MAX_DELTAS',1):
            q,_=self.admit(w,p,1)
            self.assertEqual(self.open(b,q)['version'],2)
            r,_=self.admit(w,q,2)
            self.assertEqual(self.open(b,r)['version'],1)
            full,report=recover_full(v,b,reviewed=True)
            self.assertEqual(report['chain_depth'],0)
        self.assertEqual(self.open(b,p)['version'],1)
        self.assertEqual(self.open(b,q)['version'],2)
        self.assertEqual(verify_backup(full,v,*self.args(),reviewed=True)['revision'],r.revision)

    def test_lost_delta_reply_reconciles_existing_bytes(self):
        cp,w,p,v,b=self.auto()
        save=b.save_locked
        def lost(*args,**kw):
            save(*args,**kw); raise OSError('lost delta reply')
        with patch.object(b,'save_locked',side_effect=lost):
            with self.assertRaises(OSError): self.admit(w,p,1)
        old,q,_=v.evidence()
        self.assertEqual(old,p)
        data=self.raw(b,q)
        with self.assertRaisesRegex(LedgerError,'pending witness'): recover_full(v,b,reviewed=True)
        v.confirm(w,q,reviewed=True)
        self.assertEqual(self.raw(b,q),data)
        self.assertEqual(recover_full(v,b,reviewed=True)[1]['revision'],q.revision)

    def test_restart_requires_same_incremental_policy(self):
        cp,w,p,v,b=self.auto(); q,_=self.admit(w,p,1)
        fresh=GlobalPinWitness(observer,self.scope,b'W'*32,synthetic_only=True)
        with self.assertRaisesRegex(LedgerError,'binding mismatch'):
            bind_backup(fresh,baseline.AutomaticTests.binding(self,fresh),reviewed=True)
        correct=self.binding(fresh); bind_backup(fresh,correct,reviewed=True)
        z=self.segment(cp); bind(z,q,fresh,reviewed=True)
        r,_=self.admit(z,q,2)
        self.assertEqual(recover_full(fresh,correct,reviewed=True)[1]['revision'],r.revision)

    def test_single_statement_backup_read_exact_bytes_and_bounds(self):
        from unittest.mock import Mock
        from segmented_backup_fixture import MAX_BUNDLE
        from segmented_fixture_ledger import GlobalPin
        cp,w,p,v,b=self.auto()
        raw=self.raw(b,p)
        cur=Mock()
        cur.fetchone.return_value=(sha(raw),len(raw),memoryview(raw))
        self.assertEqual(b.store._read(cur,p),raw)
        cur.execute.assert_called_once()
        self.assertEqual(cur.execute.call_args.args[1],(MAX_BUNDLE,self.scope,p.revision,p.digest))
        self.assertIn('CASE WHEN octet_length(blob)',cur.execute.call_args.args[0])
        for row in (None,(sha(raw),MAX_BUNDLE+1,None),(sha(raw),len(raw),None),
                    ('0'*64,len(raw),raw),(sha(raw),len(raw)+1,raw)):
            cur.reset_mock(); cur.fetchone.return_value=row
            with self.assertRaises(LedgerError): b.store._read(cur,p)
            cur.execute.assert_called_once()
        with b.store._tx() as real:
            with self.assertRaises(LedgerError):
                b.store._read(real,GlobalPin(p.revision,'0'*64))

    def test_canonical_fast_path_matches_public_chain_and_verifies_all_links(self):
        import incremental_backup_fixture as module
        cp,w,p,v,b=self.auto()
        q,_=self.admit(w,p,1)
        r=self.turn(w,q)
        base=self.open(b,p); d1=self.open(b,q); d2=self.open(b,r)
        doc1=apply_delta(base,d1,sha(self.raw(b,p)))
        doc2=apply_delta(doc1,d2,sha(self.raw(b,q)))
        self.assertEqual(make_delta(base,doc1,sha(self.raw(b,p))),d1)
        self.assertEqual(make_delta(doc1,doc2,sha(self.raw(b,q))),d2)
        with patch.object(module,'_normalize',side_effect=AssertionError('redundant normalization')), \
             patch.object(module,'_decode',wraps=module._decode) as dec, \
             patch.object(module,'verify_document',wraps=module.verify_document) as verify:
            full,report=recover_full(v,b,reviewed=True)
            self.assertEqual(dec.call_count,3)
            verify.assert_called_once()
        self.assertEqual(_open_bundle(self.scope,r,full,self.reviewer.public_key(),b.key),doc2)
        self.assertEqual(report['chain_depth'],2)

    def test_postcommit_candidate_readback_still_rejects_corrupted_ancestor(self):
        cp,w,p,v,b=self.auto()
        q,_=self.admit(w,p,1)
        def fail(*args,**kw):
            raise OSError('backup unavailable before confirmation')
        with patch.object(b,'save_locked',side_effect=fail):
            with self.assertRaises(OSError): self.admit(w,q,2)
        old,pending,config=v.evidence()
        self.assertEqual(old,q)
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('UPDATE f75_backup.bundle SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s AND revision=%s',(self.scope,p.revision))
        finally: db.close()
        with self.assertRaisesRegex(LedgerError,'stored backup digest mismatch'):
            v.confirm(w,pending,reviewed=True)
        self.assertEqual(v.evidence(),(old,pending,config))

if __name__=='__main__': unittest.main(verbosity=2)
