"""Requires the real pinned GitHub baseline; not a standalone test."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from archive_fenced_vault import ArchiveFencedVault
from disaster_recovery import VaultError
from fenced_vault import FencedVault
from journal_history import TABLE
from session_state import initialize
from state_store import save_checkpoint
from test_f55b_history import pair, SCOPE, KEY


class ArchiveIntegrationTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.root=Path(temp.name); source=self.root/'source'; source.mkdir(); initialize(source,123,'-100456')
        save_checkpoint(source/'alert_state.json',{'zones':{},'signal_outbox':{'version':1,'next_id':1,'items':[]}})
        self.path=self.root/'vault'; self.now=1000
        self.legacy,self.pin=FencedVault.create(self.path,SCOPE,KEY,source,clock=lambda:self.now)
        # Explicitly synthetic terminal history injection; not a live receipt.
        with self.legacy._tx() as db:
            old,head=self.legacy._read(db); head['epoch']=2; head['journal']=pair(); self.pin=self.legacy._write(db,old,head)
        self.vault=ArchiveFencedVault(self.path,SCOPE,KEY,clock=lambda:self.now,synthetic_only=True)
    def migrate(self): return self.vault.compact(self.pin,reviewed=True,migrate=True)[0]
    def test_migration_and_real_capacity(self):
        pin=self.migrate(); self.assertEqual(self.vault.inspect(pin)[1]['journal'],{})
        self.assertEqual(self.vault.archived_evidence(pin),pair())
        with self.assertRaises(Exception): self.legacy.inspect()
    def test_full_4096_row_capacity_release(self):
        from tools.f55b_benchmark import fixture_rows
        rows=fixture_rows(SCOPE,4096)
        with self.legacy._tx() as db:
            old,head=self.legacy._read(db); head['journal']=rows; self.pin=self.legacy._write(db,old,head)
        pin,count=self.vault.compact(self.pin,reviewed=True,migrate=True)
        self.assertEqual(count,4096)
        self.assertEqual(self.vault.archived_evidence(pin),rows)
        self.assertEqual(self.vault.inspect(pin)[1]['journal'],{})
        runner=self.root/'full-runner'; runner.mkdir()
        lease,_=self.vault.claim(runner,pin)
        self.assertEqual(self.vault.journal_remaining(lease),4096)

    def test_review_required(self):
        with self.assertRaises(VaultError): self.vault.compact(self.pin,migrate=True)
        self.assertEqual(self.legacy.inspect()[0],self.pin)
    def test_stale_pin(self):
        pin=self.migrate()
        with self.assertRaises(VaultError): self.vault.archived_evidence(self.pin)
        self.assertEqual(self.vault.archived_evidence(pin),pair())
    def test_active_owner_blocks(self):
        runner=self.root/'runner'; runner.mkdir(); self.legacy.claim(runner,self.pin); current=self.legacy.inspect()[0]
        with self.assertRaises(VaultError): self.vault.compact(current,reviewed=True,migrate=True)
    def test_transaction_rollback(self):
        with patch.object(FencedVault,'_write',side_effect=OSError('fixture')),self.assertRaises(OSError): self.migrate()
        self.assertEqual(self.legacy.inspect()[0],self.pin)
        with sqlite3.connect(self.path) as db: self.assertIsNone(db.execute('SELECT name FROM sqlite_master WHERE name=?',(TABLE,)).fetchone())
        self.migrate()
    def test_archive_tamper(self):
        pin=self.migrate()
        with sqlite3.connect(self.path) as db: db.execute(f'DELETE FROM {TABLE}')
        with self.assertRaises(VaultError): self.vault.inspect(pin)
    def test_new_claim_and_legacy_begin_denied(self):
        pin=self.migrate(); runner=self.root/'runner'; runner.mkdir(); lease,_=self.vault.claim(runner,pin)
        self.assertEqual(self.vault.journal_remaining(lease),4096)
        with self.assertRaises(VaultError): self.vault.begin(lease,'op','sendMessage',{'chat_id':'123','text':'synthetic'})
        current=self.vault.inspect()[0]; self.assertEqual(self.vault.archived_evidence(current),pair())
    def test_write_guard(self):
        pin=self.migrate()
        with self.vault._tx() as db:
            old,head=self.vault._read(db); head['journal']=pair()
            with self.assertRaises(VaultError): self.vault._write(db,old,head)
        self.assertEqual(self.vault.inspect()[0],pin)

if __name__=='__main__': unittest.main()
