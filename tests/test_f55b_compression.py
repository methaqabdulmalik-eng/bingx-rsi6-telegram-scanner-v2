"""F.5.5b.3 bounded authenticated history compression regression tests."""
import hashlib
import sqlite3
import unittest
import zlib
from unittest.mock import patch
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from head_codec import MAGIC
from journal_compaction_plan import PlanError, canonical
from journal_history import History, TABLE
from disaster_recovery import VaultError
import test_f55b_history as hf
import test_f55b_integration as vf
from tools.f55b_benchmark import fixture_rows

class CompressionTests(unittest.TestCase):
    def setUp(self):
        f=hf.HistoryTests(); f.setUp(); self.addCleanup(f.doCleanups)
        self.f=f; self.db=f.db
        self.h=History(hf.SCOPE,hf.KEY,compact=True)
    def append(self):
        rows=fixture_rows(hf.SCOPE,128)
        # Exclude the original pair by using the fixture's distinct key.
        self.db.execute('BEGIN IMMEDIATE')
        ref,allrows=self.h.append(self.db,self.f.ref,rows)
        self.db.commit()
        return ref,allrows
    def plaintext(self):
        generation,blob=self.db.execute(f'SELECT generation,blob FROM {TABLE}').fetchone()
        return AESGCM(self.h.key).decrypt(blob[:12],blob[12:],self.h._aad(generation))
    def test_read_old_format(self):
        self.assertEqual(self.h.read(self.db,self.f.ref),self.f.rows)
    def test_roundtrip_and_size(self):
        ref,rows=self.append()
        data=self.plaintext()
        self.assertTrue(data.startswith(MAGIC))
        self.assertLess(len(data),len(canonical(rows))*0.9)
        self.assertEqual(self.h.read(self.db,ref),rows)
        self.assertEqual(self.f.h.read(self.db,ref),rows)
    def test_warm_tamper(self):
        ref,_=self.append(); self.h.index(self.db,ref)
        blob=self.db.execute(f'SELECT blob FROM {TABLE}').fetchone()[0]
        self.db.execute(f'UPDATE {TABLE} SET blob=?',(blob[:-1]+bytes([blob[-1]^1]),))
        with self.assertRaises(PlanError): self.h.index(self.db,ref)
    def test_bounded_decode(self):
        ref,rows=self.append()
        with patch('journal_history.MAX_BYTES',len(canonical(rows))-1):
            with self.assertRaises(PlanError): self.h.read(self.db,ref)
    def test_authenticated_invalid_stream(self):
        ref,_=self.append(); nonce=bytes(range(12))
        blob=nonce+AESGCM(self.h.key).encrypt(nonce,MAGIC+b'invalid',self.h._aad(ref['generation']))
        self.db.execute(f'UPDATE {TABLE} SET blob=?',(blob,))
        with self.assertRaises(PlanError):
            self.h.read(self.db,{**ref,'sha256':hashlib.sha256(blob).hexdigest()})
    def test_authenticated_trailing_stream(self):
        ref,rows=self.append(); nonce=bytes(range(12))
        blob=nonce+AESGCM(self.h.key).encrypt(nonce,MAGIC+zlib.compress(canonical(rows))+b'trailing',self.h._aad(ref['generation']))
        self.db.execute(f'UPDATE {TABLE} SET blob=?',(blob,))
        with self.assertRaises(PlanError):
            self.h.read(self.db,{**ref,'sha256':hashlib.sha256(blob).hexdigest()})
    def test_rollback_preserves_old(self):
        self.db.execute('BEGIN IMMEDIATE')
        ref,_=self.h.append(self.db,self.f.ref,fixture_rows(hf.SCOPE,128))
        self.h.index(self.db,ref); self.db.rollback()
        self.assertEqual(self.h.read(self.db,self.f.ref),self.f.rows)
        with self.assertRaises(PlanError): self.h.index(self.db,ref)
    def test_invalid_option(self):
        with self.assertRaises(PlanError): History(hf.SCOPE,hf.KEY,compact=1)

class CompressionIntegrationTests(unittest.TestCase):
    def setUp(self):
        f=vf.ArchiveIntegrationTests(); f.setUp(); self.addCleanup(f.doCleanups)
        self.f=f
        f.vault.cache_history=True
        f.vault.history.compact=True
    def test_full_capacity_compressed(self):
        self.f.test_full_4096_row_capacity_release()
        with sqlite3.connect(self.f.path) as db:
            generation,blob=db.execute(f'SELECT generation,blob FROM {TABLE}').fetchone()
            h=self.f.vault.history
            self.assertTrue(AESGCM(h.key).decrypt(blob[:12],blob[12:],h._aad(generation)).startswith(MAGIC))
    def test_write_guard(self):
        self.f.test_write_guard()
    def test_bad_option(self):
        f=self.f
        with self.assertRaises(VaultError):
            type(f.vault)(f.path,hf.SCOPE,hf.KEY,synthetic_only=True,compact_history=1)
