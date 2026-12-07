"""PG isolated sealed backup, offline reconstruction and immutable store."""
import json
import unittest
from unittest.mock import patch
from tools import mandatory_witness_tests as baseline
from tools.postgres_tests import connect,client,admin,KEY
from tools.dynamic_fifo_tests import TOKEN
from delta_ledger import LedgerError
from segmented_backup_fixture import export_backup,verify_backup,_open_bundle,_seal
from segmented_backup_store import BackupStore
from mandatory_witness_fixture import bind
from cold_archive import _inventory

BKEY=b'B'*32
def backup_connect(): return connect('f75_backup_writer')

class BackupTests(unittest.TestCase):
    setUp=baseline.MandatoryTests.setUp
    tearDown=baseline.MandatoryTests.tearDown
    alert=baseline.MandatoryTests.alert
    export=baseline.MandatoryTests.export
    save=baseline.MandatoryTests.save
    path=baseline.MandatoryTests.path
    checkpoint=baseline.MandatoryTests.checkpoint
    admit=baseline.MandatoryTests.admit
    settled=baseline.MandatoryTests.settled
    segment=baseline.MandatoryTests.segment
    ready=baseline.MandatoryTests.ready
    turn=baseline.MandatoryTests.turn
    reopen=baseline.MandatoryTests.reopen
    guarded=baseline.MandatoryTests.guarded
    setup_witness=baseline.MandatoryTests.setup_witness
    mandatory=baseline.MandatoryTests.mandatory

    def args(self):
        return KEY,self.signer.public_key(),self.reviewer.public_key(),BKEY

    def bundle(self,w,p,v):
        return export_backup(w,p,v,self.reviewer,BKEY,reviewed=True)

    def test_rotated_history_reconstructs_without_primary(self):
        cp,w,p,v=self.mandatory()
        q,_=self.admit(w,p,1)
        r=self.turn(w,q); z=self.reopen(cp,r)
        bind(z,r,v,reviewed=True)
        end,_=self.admit(z,r,2)
        data=self.bundle(z,end,v)
        with z._tx() as cur: state,total=z._replay(cur,end)
        expected=_inventory(z,end,state,total)
        # Remove access to original archive and original connection factory
        # in this disposable fixture; backup reconstructs its own archive.
        with patch.object(z,'connect',side_effect=OSError('primary unavailable')), patch.object(z._store,'load',side_effect=OSError('archive unavailable')):
            result=verify_backup(data,v,*self.args(),reviewed=True)
        self.assertEqual({k:result[k] for k in expected},expected)
        self.assertEqual(result['rotations'],1)
        self.assertEqual(result['primary_connections'],0)
        print('F75_BACKUP_METRICS '+json.dumps(result,sort_keys=True),flush=True)

    def test_stale_backup_and_pending_rejected(self):
        cp,w,p,v=self.mandatory()
        data=self.bundle(w,p,v)
        q,_=self.admit(w,p,1)
        with self.assertRaises(LedgerError): verify_backup(data,v,*self.args(),reviewed=True)
        data=self.bundle(w,q,v)
        with patch.object(v,'confirm',side_effect=OSError('lost confirm')):
            with self.assertRaises(OSError): self.admit(w,q,2)
        with self.assertRaisesRegex(LedgerError,'pending witness'): verify_backup(data,v,*self.args(),reviewed=True)

    def test_tamper_and_wrong_keys_denied(self):
        cp,w,p,v=self.mandatory(); data=self.bundle(w,p,v)
        for changed in (data[:-1],data[:-1]+bytes([data[-1]^1])):
            with self.assertRaises(LedgerError): verify_backup(changed,v,*self.args(),reviewed=True)
        with self.assertRaises(LedgerError): verify_backup(data,v,KEY,self.signer.public_key(),self.reviewer.public_key(),b'X'*32,reviewed=True)
        with self.assertRaises(LedgerError): verify_backup(data,v,b'X'*32,*self.args()[1:],reviewed=True)

    def test_signed_incomplete_history_rejected(self):
        cp,w,p,v=self.mandatory(); q,_=self.admit(w,p,1)
        data=self.bundle(w,q,v)
        doc=_open_bundle(self.scope,q,data,self.reviewer.public_key(),BKEY)
        doc['events'].pop()
        bad=_seal(self.scope,q,doc,self.reviewer,BKEY)
        with self.assertRaisesRegex(LedgerError,'history count'): verify_backup(bad,v,*self.args(),reviewed=True)

    def test_write_once_store_and_exact_readback(self):
        cp,w,p,v=self.mandatory(); data=self.bundle(w,p,v)
        s=BackupStore(backup_connect,v,synthetic_only=True)
        a=s.publish(data,*self.args(),reviewed=True)
        self.assertEqual(s.publish(data,*self.args(),reviewed=True),a)
        other=self.bundle(w,p,v)
        self.assertNotEqual(other,data)
        with self.assertRaisesRegex(LedgerError,'no overwrite'): s.publish(other,*self.args(),reviewed=True)
        self.assertEqual(s.load(*self.args(),reviewed=True),a)
        q,_=self.admit(w,p,1)
        with self.assertRaisesRegex(LedgerError,'exact backup missing'): s.load(*self.args(),reviewed=True)

    def test_backup_role_permissions(self):
        cp,w,p,v=self.mandatory(); s=BackupStore(backup_connect,v,synthetic_only=True)
        s.publish(self.bundle(w,p,v),*self.args(),reviewed=True)
        import psycopg2
        for fn,sql in ((backup_connect,'DELETE FROM f75_backup.bundle'),
                       (backup_connect,'UPDATE f75_backup.bundle SET blob=blob'),
                       (backup_connect,'SELECT blob FROM f73_fixture.event'),
                       (client,'SELECT blob FROM f75_backup.bundle')):
            db=fn()
            try:
                with db.cursor() as cur:
                    with self.assertRaises(psycopg2.errors.InsufficientPrivilege): cur.execute(sql)
            finally: db.rollback(); db.close()

    def test_wrong_configuration_even_with_valid_signature(self):
        cp,w,p,v=self.mandatory(); data=self.bundle(w,p,v)
        doc=_open_bundle(self.scope,p,data,self.reviewer.public_key(),BKEY)
        doc['lease_policy']=[120000,20000,5000]
        changed=_seal(self.scope,p,doc,self.reviewer,BKEY)
        with self.assertRaisesRegex(LedgerError,'configuration mismatch'):
            verify_backup(changed,v,*self.args(),reviewed=True)

if __name__=='__main__': unittest.main(verbosity=2)
