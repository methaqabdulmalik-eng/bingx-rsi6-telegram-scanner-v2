"""F.5.5b.6 synthetic segmented history tests."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from journal_compaction_plan import PlanError
from segmented_history import SegmentedHistory, MANIFEST, SEGMENTS
from disaster_recovery import VaultError
from tools.f55b_benchmark import fixture_rows, extend_synthetic_archive
import test_f55b_history as hf
import test_f55b_integration as vf

class SegmentedTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.db=sqlite3.connect(Path(tmp.name)/'db',isolation_level=None)
        self.addCleanup(self.db.close)
        self.h=SegmentedHistory(hf.SCOPE,hf.KEY,compact=True)
        self.db.execute('BEGIN IMMEDIATE'); self.h.init(self.db)
        self.ref,self.rows=self.h.append(self.db,None,hf.pair()); self.db.commit()
    def append(self,rows=None):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            result=self.h.append(self.db,self.ref,hf.pair(2) if rows is None else rows)
            self.db.commit()
            return result
        except BaseException:
            self.db.rollback()
            raise
    def test_append_keeps_old_ciphertext(self):
        old=self.db.execute(f'SELECT blob FROM {SEGMENTS} WHERE seq=1').fetchone()[0]
        ref,rows=self.append()
        self.assertEqual(self.db.execute(f'SELECT blob FROM {SEGMENTS} WHERE seq=1').fetchone()[0],old)
        self.assertEqual(self.h.read(self.db,ref),{**hf.pair(),**hf.pair(2)})
        with self.assertRaises(PlanError): self.h.read(self.db,self.ref)
    def test_warm_segment_tamper(self):
        self.h.index(self.db,self.ref)
        b=self.db.execute(f'SELECT blob FROM {SEGMENTS}').fetchone()[0]
        self.db.execute(f'UPDATE {SEGMENTS} SET blob=?',(b[:-1]+bytes([b[-1]^1]),))
        with self.assertRaises(PlanError): self.h.index(self.db,self.ref)
    def test_warm_manifest_tamper(self):
        self.h.index(self.db,self.ref)
        b=self.db.execute(f'SELECT blob FROM {MANIFEST}').fetchone()[0]
        self.db.execute(f'UPDATE {MANIFEST} SET blob=?',(b[:-1]+bytes([b[-1]^1]),))
        with self.assertRaises(PlanError): self.h.index(self.db,self.ref)
    def test_missing_segment(self):
        self.h.index(self.db,self.ref); self.db.execute(f'DELETE FROM {SEGMENTS}')
        with self.assertRaises(PlanError): self.h.index(self.db,self.ref)
    def test_extra_segment(self):
        self.h.index(self.db,self.ref); self.db.execute(f'INSERT INTO {SEGMENTS} VALUES(2,?)',(b'bad',))
        with self.assertRaises(PlanError): self.h.index(self.db,self.ref)
    def test_swap_segments(self):
        ref,_=self.append()
        self.h.index(self.db,ref)
        a,b=[x[0] for x in self.db.execute(f'SELECT blob FROM {SEGMENTS} ORDER BY seq')]
        self.db.execute(f'UPDATE {SEGMENTS} SET blob=? WHERE seq=1',(b,))
        self.db.execute(f'UPDATE {SEGMENTS} SET blob=? WHERE seq=2',(a,))
        with self.assertRaises(PlanError): self.h.index(self.db,ref)
    def test_duplicate(self):
        with self.assertRaises(PlanError): self.append(hf.pair())
        self.assertEqual(self.h.read(self.db,self.ref),hf.pair())
    def test_cross_segment_target_collision(self):
        rows=hf.pair(2)
        for r in rows.values():
            r['receipts']=[1]
            if r['method']=='editMessageText': r['payload']['message_id']=1
        with self.assertRaises(PlanError): self.append(rows)
    def test_wrong_key_scope(self):
        for h in (SegmentedHistory(hf.SCOPE,bytes(32)),SegmentedHistory('wrong/scope',hf.KEY)):
            with self.assertRaises(PlanError): h.index(self.db,self.ref)
    def test_wrong_ref_count(self):
        self.h.index(self.db,self.ref)
        with self.assertRaises(PlanError): self.h.index(self.db,{**self.ref,'count':4})
    def test_rollback_warm_index(self):
        self.db.execute('BEGIN IMMEDIATE')
        new,_=self.h.append(self.db,self.ref,hf.pair(2))
        self.h.index(self.db,new); self.db.rollback()
        self.assertEqual(self.h.read(self.db,self.ref),hf.pair())
        with self.assertRaises(PlanError): self.h.index(self.db,new)
    def test_immutable_index(self):
        ids,targets=self.h.index(self.db,self.ref)
        self.assertIsInstance(ids,frozenset); self.assertIsInstance(targets,frozenset)
        self.h.read(self.db,self.ref).clear()
        self.assertEqual(self.h.index(self.db,self.ref),(ids,targets))
    def test_requires_transaction(self):
        with self.assertRaises(PlanError): self.h.append(self.db,self.ref,hf.pair(2))
    def test_max_rows_overflow(self):
        from unittest.mock import patch
        with patch('segmented_history.MAX_ROWS',2),patch('journal_history.MAX_ROWS',2):
            with self.assertRaises(PlanError): self.append()
        self.assertEqual(self.h.read(self.db,self.ref),hf.pair())

class SegmentIntegrationTests(unittest.TestCase):
    def setUp(self):
        f=vf.ArchiveIntegrationTests(); f.setUp(); self.addCleanup(f.doCleanups)
        self.f=f
        self.v=type(f.vault)(f.path,hf.SCOPE,hf.KEY,clock=lambda:f.now,synthetic_only=True,
             cache_history=True,compact_history=True,reuse_tx_evidence=True,segmented_history=True)
    def test_opt_in(self):
        with self.assertRaises(VaultError):
            type(self.v)(self.f.path,hf.SCOPE,hf.KEY,synthetic_only=True,segmented_history=True)
    def test_full_capacity_and_legacy_rejected(self):
        f=self.f; rows=fixture_rows(hf.SCOPE,4096)
        with f.legacy._tx() as db:
            old,head=f.legacy._read(db); head['journal']=rows; f.pin=f.legacy._write(db,old,head)
        pin,n=self.v.compact(f.pin,reviewed=True,migrate=True)
        self.assertEqual(n,4096)
        for offset in (4096,8192,12288):
            pin,added=extend_synthetic_archive(self.v,pin,4096,offset)
            rows.update(added)
        self.assertEqual(self.v.archived_evidence(pin),rows)
        self.assertEqual(len(rows),16384)
        with self.assertRaises(Exception): f.vault.inspect(pin)
        with self.v._tx() as db:
            old,head=self.v._read(db); head['journal']=fixture_rows(hf.SCOPE,2,offset=16384)
            held=self.v._write(db,old,head)
        with self.assertRaises(VaultError): self.v.compact(held,reviewed=True)
        self.assertEqual(self.v.archived_evidence(held),rows)
        self.assertEqual(len(self.v.inspect(held)[1]['journal']),2)
    def test_same_tx_tamper(self):
        pin,_=self.v.compact(self.f.pin,reviewed=True,migrate=True)
        with self.assertRaises(VaultError):
            with self.v._tx() as db:
                old,head=self.v._read(db)
                db.execute(f'DELETE FROM {SEGMENTS}')
                self.v._write(db,old,head)
        self.assertEqual(self.v.archived_evidence(pin),hf.pair())
    def test_claim_and_duplicate_guard(self):
        pin,_=self.v.compact(self.f.pin,reviewed=True,migrate=True)
        runner=self.f.root/'segment-runner'; runner.mkdir()
        lease,pin=self.v.claim(runner,pin)
        self.assertEqual(self.v.journal_remaining(lease),4096)
        with self.assertRaises(VaultError):
            with self.v._tx() as db:
                old,head=self.v._read(db); head['journal']=hf.pair()
                self.v._write(db,old,head)
        self.assertEqual(self.v.archived_evidence(pin),hf.pair())
