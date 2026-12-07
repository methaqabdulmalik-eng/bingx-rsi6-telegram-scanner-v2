"""F.5.5b.5: transaction-bound immutable evidence; synthetic only."""
import unittest
from unittest.mock import patch
import sqlite3
from disaster_recovery import VaultError
from fenced_vault import FencedVault
from journal_history import TABLE
from tools.f55b_benchmark import fixture_rows
import test_f55b_history as hf
import test_f55b_integration as vf

class TxEvidenceTests(unittest.TestCase):
    def setUp(self):
        f=vf.ArchiveIntegrationTests(); f.setUp(); self.addCleanup(f.doCleanups)
        self.f=f
        self.v=type(f.vault)(f.path,hf.SCOPE,hf.KEY,clock=lambda:f.now,
            synthetic_only=True,cache_history=True,compact_history=True,reuse_tx_evidence=True)
        self.pin=self.v.compact(f.pin,reviewed=True,migrate=True)[0]
    def test_option_guard(self):
        for kw in ({'reuse_tx_evidence':1},{'reuse_tx_evidence':True,'cache_history':False}):
            with self.assertRaises(VaultError):
                type(self.v)(self.f.path,hf.SCOPE,hf.KEY,synthetic_only=True,**kw)
    def test_reuse_avoids_second_authenticated_head_decode(self):
        with self.v._tx() as db:
            old,head=self.v._read(db)
            with patch.object(FencedVault,'_read',side_effect=AssertionError('second decode')):
                new=self.v._write(db,old,head)
        self.assertEqual(self.v.inspect(new)[0],new)
        self.assertFalse(self.v._tx_evidence)
    def test_same_transaction_head_blob_tamper(self):
        with self.assertRaises(VaultError):
            with self.v._tx() as db:
                old,head=self.v._read(db)
                blob=db.execute('SELECT blob FROM fenced_head').fetchone()[0]
                db.execute('UPDATE fenced_head SET blob=?',(blob[:-1]+bytes([blob[-1]^1]),))
                self.v._write(db,old,head)
        self.assertEqual(self.v.inspect(self.pin)[0],self.pin)
        self.assertFalse(self.v._tx_evidence)
    def test_same_transaction_archive_blob_tamper(self):
        with self.assertRaises(VaultError):
            with self.v._tx() as db:
                old,head=self.v._read(db)
                blob=db.execute(f'SELECT blob FROM {TABLE}').fetchone()[0]
                db.execute(f'UPDATE {TABLE} SET blob=?',(blob[:-1]+bytes([blob[-1]^1]),))
                self.v._write(db,old,head)
        self.assertEqual(self.v.archived_evidence(self.pin),hf.pair())
    def test_same_transaction_archive_deleted(self):
        with self.assertRaises(VaultError):
            with self.v._tx() as db:
                old,head=self.v._read(db)
                db.execute(f'DELETE FROM {TABLE}')
                self.v._write(db,old,head)
        self.assertEqual(self.v.archived_evidence(self.pin),hf.pair())
    def test_mutated_reference_rejected(self):
        with self.assertRaises(VaultError):
            with self.v._tx() as db:
                old,head=self.v._read(db)
                head['history']['count']+=2
                self.v._write(db,old,head)
        self.assertEqual(self.v.inspect(self.pin)[0],self.pin)
    def test_old_ids_not_aliased(self):
        with self.v._tx() as db:
            old,head=self.v._read(db)
            head['journal']=fixture_rows(hf.SCOPE,2,offset=4096)
            pin=self.v._write(db,old,head)
        with self.assertRaises(VaultError):
            with self.v._tx() as db:
                old,head=self.v._read(db)
                head['journal'].clear()
                self.v._write(db,old,head)
        self.assertEqual(self.v.inspect(pin)[1]['journal'],fixture_rows(hf.SCOPE,2,offset=4096))
    def test_duplicate_id_rejected(self):
        with self.assertRaises(VaultError):
            with self.v._tx() as db:
                old,head=self.v._read(db)
                head['journal']=hf.pair()
                self.v._write(db,old,head)
        self.assertEqual(self.v.inspect(self.pin)[0],self.pin)
    def test_stale_receipt_rejected(self):
        with self.assertRaises(VaultError):
            with self.v._tx() as db:
                _,head=self.v._read(db)
                self.v._write(db,self.f.pin,head)
        self.assertEqual(self.v.inspect(self.pin)[0],self.pin)
    def test_no_cross_transaction_reuse(self):
        with self.v._tx() as db:
            old,head=self.v._read(db)
        self.assertFalse(self.v._tx_evidence)
        with sqlite3.connect(self.f.path) as db:
            db.execute(f'DELETE FROM {TABLE}')
        with self.assertRaises(VaultError):
            self.v.inspect(old)
    def test_write_then_read_and_write(self):
        with self.v._tx() as db:
            old,head=self.v._read(db)
            new=self.v._write(db,old,head)
            self.assertIsNone(self.v._tx_evidence[db])
            old,head=self.v._read(db)
            self.assertEqual(old,new)
            final=self.v._write(db,old,head)
        self.assertEqual(self.v.inspect(final)[0],final)
    def test_without_read_falls_back(self):
        with self.v._tx() as db:
            old,head=FencedVault._read(self.v,db)
            self.assertIsNone(self.v._tx_evidence[db])
            pin=self.v._write(db,old,head)
        self.assertEqual(self.v.inspect(pin)[0],pin)
    def test_rollback_after_write(self):
        with self.assertRaises(OSError):
            with self.v._tx() as db:
                old,head=self.v._read(db)
                self.v._write(db,old,head)
                raise OSError('synthetic interruption')
        self.assertFalse(self.v._tx_evidence)
        self.assertEqual(self.v.inspect(self.pin)[0],self.pin)
    def test_owner_claim_and_receipts(self):
        runner=self.f.root/'tx-runner'; runner.mkdir()
        lease,pin=self.v.claim(runner,self.pin)
        self.assertEqual(self.v.journal_remaining(lease),4096)
        self.assertEqual(self.v.archived_evidence(pin),hf.pair())
