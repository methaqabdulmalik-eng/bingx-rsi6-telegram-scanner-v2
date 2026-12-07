"""F.5.5b.4: optional active-head compression and maximum historical capacity."""
import unittest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from disaster_recovery import VaultError
from head_codec import MAGIC
from journal_history import TABLE
from journal_compaction_plan import PlanError
from tools.f55b_benchmark import fixture_rows, extend_synthetic_archive
import test_f55b_integration as vf
import test_f55b_history as hf

class ActiveHeadTests(unittest.TestCase):
    def setUp(self):
        f=vf.ArchiveIntegrationTests(); f.setUp(); self.addCleanup(f.doCleanups)
        self.f=f
        self.v=type(f.vault)(f.path,hf.SCOPE,hf.KEY,clock=lambda:f.now,
            synthetic_only=True,cache_history=True,compact_history=True,compact_active_head=True)
    def test_invalid_option(self):
        with self.assertRaises(VaultError):
            type(self.v)(self.f.path,hf.SCOPE,hf.KEY,synthetic_only=True,compact_active_head=1)
    def test_head_roundtrip_and_cross_reader(self):
        pin,_=self.v.compact(self.f.pin,reviewed=True,migrate=True)
        with self.v._tx() as db:
            old,head=self.v._read(db)
            head['journal']=fixture_rows(hf.SCOPE,128,offset=4096)
            new=self.v._write(db,old,head)
            rev,sha,blob=db.execute('SELECT revision,sha,blob FROM fenced_head').fetchone()
            plain=AESGCM(self.v.key).decrypt(blob[:12],blob[12:],self.v._aad(rev))
            self.assertTrue(plain.startswith(MAGIC))
        self.assertEqual(self.f.vault.inspect(new)[1]['journal'],head['journal'])
        self.assertEqual(self.v.archived_evidence(new),hf.pair())
    def test_same_transaction_archive_tamper(self):
        pin,_=self.v.compact(self.f.pin,reviewed=True,migrate=True)
        with self.assertRaises(VaultError):
            with self.v._tx() as db:
                old,head=self.v._read(db)
                db.execute(f'DELETE FROM {TABLE}')
                self.v._write(db,old,head)
        self.assertEqual(self.v.archived_evidence(pin),hf.pair())
    def test_compressed_active_head_guard(self):
        pin,_=self.v.compact(self.f.pin,reviewed=True,migrate=True)
        with self.assertRaises(VaultError):
            with self.v._tx() as db:
                old,head=self.v._read(db)
                head['journal']=hf.pair()
                self.v._write(db,old,head)
        self.assertEqual(self.v.inspect(pin)[1]['journal'],{})
    def test_large_capacity_and_overflow(self):
        f=self.f; rows=fixture_rows(hf.SCOPE,4096)
        with f.legacy._tx() as db:
            old,head=f.legacy._read(db); head['journal']=rows
            f.pin=f.legacy._write(db,old,head)
        pin,n=self.v.compact(f.pin,reviewed=True,migrate=True)
        self.assertEqual(n,4096)
        for offset in (4096,8192,12288):
            pin,added=extend_synthetic_archive(self.v,pin,4096,offset)
            rows.update(added)
            self.assertEqual(self.v.archived_evidence(pin),rows)
            self.assertEqual(self.v.inspect(pin)[1]['journal'],{})
        self.assertEqual(len(rows),16384)
        with self.v._tx() as db:
            old,head=self.v._read(db)
            head['journal']=fixture_rows(hf.SCOPE,2,offset=16384)
            held=self.v._write(db,old,head)
        with self.assertRaises(VaultError):
            self.v.compact(held,reviewed=True)
        self.assertEqual(self.v.archived_evidence(held),rows)
        self.assertEqual(self.v.inspect(held)[1]['journal'],fixture_rows(hf.SCOPE,2,offset=16384))

class FixtureAndIndexTests(unittest.TestCase):
    def test_fixture_offsets(self):
        a=fixture_rows(hf.SCOPE,4096)
        b=fixture_rows(hf.SCOPE,4096,offset=4096)
        self.assertTrue(a.keys().isdisjoint(b))
    def test_invalid_offsets(self):
        for offset in (-2,1,True,16386):
            with self.assertRaises(ValueError): fixture_rows(hf.SCOPE,2,offset=offset)
    def test_index_removal_guard(self):
        f=hf.HistoryTests(); f.setUp(); self.addCleanup(f.doCleanups)
        idx=f.h.index(f.db,f.ref)
        with self.assertRaises(PlanError):
            f.h.check_index({},idx,old_active={'x':{}})
    def test_index_empty(self):
        f=hf.HistoryTests(); f.setUp(); self.addCleanup(f.doCleanups)
        f.h.check_index({},f.h.index(f.db,f.ref),old_active={})
