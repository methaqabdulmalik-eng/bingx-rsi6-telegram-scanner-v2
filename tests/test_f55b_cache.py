"""F.5.5b.2 immutable verified historical index regression tests."""
import sqlite3
from unittest.mock import patch
from journal_compaction_plan import PlanError
from journal_history import TABLE, History
import test_f55b_history as history_fixture
from test_f55b_history import pair, SCOPE, KEY
import test_f55b_integration as integration_fixture
from disaster_recovery import VaultError
import unittest

class CacheTests(unittest.TestCase):
    def setUp(self):
        self.fixture=history_fixture.HistoryTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.h=self.fixture.h; self.db=self.fixture.db; self.ref=self.fixture.ref
    def test_hit_avoids_decrypt(self):
        index=self.h.index(self.db,self.ref)
        with patch.object(self.h,'_decode',side_effect=AssertionError('cache miss')):
            self.assertEqual(self.h.index(self.db,self.ref),index)
    def test_immutable(self):
        ids,targets=self.h.index(self.db,self.ref)
        self.assertIsInstance(ids,frozenset); self.assertIsInstance(targets,frozenset)
    def test_warm_tamper(self):
        self.h.index(self.db,self.ref)
        blob=self.db.execute(f'SELECT blob FROM {TABLE}').fetchone()[0]
        self.db.execute(f'UPDATE {TABLE} SET blob=?',(blob[:-1]+bytes([blob[-1]^1]),))
        with self.assertRaises(PlanError): self.h.index(self.db,self.ref)
    def test_warm_missing(self):
        self.h.index(self.db,self.ref); self.db.execute(f'DELETE FROM {TABLE}')
        with self.assertRaises(PlanError): self.h.index(self.db,self.ref)
    def test_warm_wrong_count(self):
        self.h.index(self.db,self.ref)
        with self.assertRaises(PlanError): self.h.index(self.db,{**self.ref,'count':3})
    def test_warm_wrong_generation(self):
        self.h.index(self.db,self.ref)
        with self.assertRaises(PlanError): self.h.index(self.db,{**self.ref,'generation':2})
    def test_rollback_cache(self):
        old=self.h.index(self.db,self.ref)
        self.db.execute('BEGIN IMMEDIATE')
        new,_=self.h.append(self.db,self.ref,pair(2))
        self.assertNotEqual(self.h.index(self.db,new),old)
        self.db.rollback()
        self.assertEqual(self.h.index(self.db,self.ref),old)
        with self.assertRaises(PlanError): self.h.index(self.db,new)
    def test_full_read_does_not_alias_index(self):
        index=self.h.index(self.db,self.ref)
        self.h.read(self.db,self.ref).clear()
        self.assertEqual(self.h.index(self.db,self.ref),index)
    def test_warm_identity_and_target_guard(self):
        index=self.h.index(self.db,self.ref)
        with self.assertRaises(PlanError): self.h.check_index(pair(),index)
        with self.assertRaises(PlanError): self.h.check_index({'new':{'method':'editMessageText','payload':{'chat_id':'123','message_id':1}}},index)
    def test_wrong_key(self):
        self.h.index(self.db,self.ref)
        with self.assertRaises(PlanError): History(SCOPE,bytes(32)).index(self.db,self.ref)

class CacheIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.fixture=integration_fixture.ArchiveIntegrationTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.vault.cache_history=True
    def test_warm_tamper_denied(self):
        f=self.fixture; pin=f.migrate(); f.vault.inspect(pin)
        with sqlite3.connect(f.path) as db: db.execute(f'DELETE FROM {TABLE}')
        with self.assertRaises(VaultError): f.vault.inspect(pin)
    def test_warm_write_guard(self):
        self.fixture.test_write_guard()
    def test_full_capacity(self):
        self.fixture.test_full_4096_row_capacity_release()
