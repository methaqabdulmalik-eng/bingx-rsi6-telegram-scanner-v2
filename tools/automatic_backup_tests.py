"""Isolated PG automatic full backup before confirmation."""
import json
import unittest
from unittest.mock import patch
from tools import segmented_backup_tests as baseline
from tools.postgres_tests import KEY,admin
from tools.global_pin_witness_tests import observer
from delta_ledger import LedgerError
from global_pin_witness_fixture import GlobalPinWitness
from segmented_backup_store import BackupStore
from automatic_backup_fixture import BackupBinding,enroll_backup,bind_backup,manifest_view
from mandatory_witness_fixture import bind

class AutomaticTests(unittest.TestCase):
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

    def binding(self,v):
        s=BackupStore(baseline.backup_connect,v,synthetic_only=True)
        return BackupBinding(s,KEY,self.signer.public_key(),self.reviewer,baseline.BKEY,synthetic_only=True)

    def auto(self):
        cp,w,p,v=self.mandatory()
        b=self.binding(v)
        enroll_backup(w,p,v,b,reviewed=True)
        return cp,w,p,v,b

    def test_confirmed_append_rotation_always_has_backup(self):
        cp,w,p,v,b=self.auto()
        self.assertEqual(manifest_view(v)['revision'],p.revision)
        q,_=self.admit(w,p,1)
        self.assertEqual(b.store.load(*self.args(),reviewed=True)['revision'],q.revision)
        r=self.turn(w,q)
        self.assertEqual(v.current(),r)
        self.assertEqual(b.store.load(*self.args(),reviewed=True)['revision'],r.revision)
        z=self.reopen(cp,r); bind(z,r,v,reviewed=True)
        end,_=self.admit(z,r,2)
        self.assertEqual(b.store.load(*self.args(),reviewed=True)['revision'],end.revision)
        result=manifest_view(v)
        self.assertEqual(result['revision'],end.revision)
        print('F75_AUTO_BACKUP_METRICS '+json.dumps(result,sort_keys=True),flush=True)

    def test_storage_failure_leaves_pending_no_confirmation(self):
        cp,w,p,v,b=self.auto()
        with patch.object(b,'save_locked',side_effect=OSError('backup unavailable')):
            with self.assertRaises(OSError): self.admit(w,p,1)
        old,q,config=v.evidence()
        self.assertEqual(old,p); self.assertIsNotNone(q)
        with self.assertRaises(LedgerError): manifest_view(v)
        self.assertEqual(w.segment_view(q)['active_events'],1)
        with self.assertRaises(LedgerError): self.admit(w,q,2)
        v.confirm(w,q,reviewed=True)
        self.assertEqual(b.store.load(*self.args(),reviewed=True)['revision'],q.revision)

    def test_lost_backup_reply_reuses_exact_committed_bytes(self):
        cp,w,p,v,b=self.auto()
        save=b.save_locked
        def lost(*args):
            save(*args)
            raise OSError('lost backup reply')
        with patch.object(b,'save_locked',side_effect=lost):
            with self.assertRaises(OSError): self.admit(w,p,1)
        old,q,_=v.evidence()
        with b.store._tx() as cur: first=b.store._read(cur,q)
        v.confirm(w,q,reviewed=True)
        with b.store._tx() as cur: self.assertEqual(b.store._read(cur,q),first)
        self.assertEqual(v.current(),q)

    def test_unbound_witness_cannot_prepare_after_restart(self):
        cp,w,p,v,b=self.auto()
        fresh=GlobalPinWitness(observer,self.scope,b'W'*32,synthetic_only=True)
        z=self.segment(cp); bind(z,p,fresh,reviewed=True)
        with self.assertRaisesRegex(LedgerError,'automatic backup binding required'):
            self.admit(z,p,1)
        bind_backup(fresh,self.binding(fresh),reviewed=True)
        q,_=self.admit(z,p,1)
        self.assertEqual(manifest_view(fresh)['revision'],q.revision)

    def test_missing_current_backup_blocks_new_prepare(self):
        cp,w,p,v,b=self.auto()
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('DELETE FROM f75_backup.bundle WHERE scope=%s',(self.scope,))
        finally: db.close()
        with self.assertRaisesRegex(LedgerError,'exact backup missing'): self.admit(w,p,1)
        self.assertEqual(v.current(),p)
        self.assertEqual(w.segment_view(p)['active_events'],0)

    def test_manifest_corruption_blocks_prepare(self):
        cp,w,p,v,b=self.auto()
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute("UPDATE f75_witness.backup_manifest SET tag=repeat('0',64) WHERE scope=%s",(self.scope,))
        finally: db.close()
        with self.assertRaisesRegex(LedgerError,'authenticated backup manifest'): self.admit(w,p,1)
        self.assertEqual(v.current(),p)

if __name__=='__main__': unittest.main(verbosity=2)
