"""Run in exact F.5.3 repository, not standalone codec environment."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from disaster_recovery import VaultError
from fenced_vault import FencedVault
from incremental_fenced_vault import IncrementalFencedVault
from session_state import initialize

class IncrementalIntegrationTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.root=Path(t.name); self.source=self.root/'source'; self.source.mkdir()
        initialize(self.source,123,'-100456'); self.now=1000; self.key=bytes(range(32)); self.path=self.root/'vault'; self.scope='fixture/f54b'
        self.legacy,self.pin=FencedVault.create(self.path,self.scope,self.key,self.source,clock=lambda:self.now)
        self.new=IncrementalFencedVault(self.path,self.scope,self.key,clock=lambda:self.now,synthetic_only=True)
    def migrate(self): return self.new.migrate_from_legacy(self.pin,reviewed=True)
    def test_migrate_and_rollback(self):
        old=self.legacy.recovery_evidence(self.pin); pin=self.migrate(); self.assertEqual(self.new.recovery_evidence(pin),old)
        with self.assertRaises(Exception): self.legacy.inspect()
        back=self.new.rollback_to_legacy(pin,reviewed=True); self.assertEqual(self.legacy.recovery_evidence(back),old); self.assertEqual(back.revision,self.pin.revision+2)
        with self.assertRaises(VaultError): self.new.inspect()
    def test_explicit_review(self):
        with self.assertRaises(VaultError): self.new.migrate_from_legacy(self.pin)
        self.assertEqual(self.legacy.inspect()[0],self.pin)
    def test_stale_pin(self):
        pin=self.migrate()
        with self.assertRaises(VaultError): self.new.rollback_to_legacy(self.pin,reviewed=True)
        self.assertEqual(self.new.inspect()[0],pin)
    def test_owner_blocks_migration(self):
        runner=self.root/'runner'; runner.mkdir(); self.legacy.claim(runner,self.pin)
        with self.assertRaises(VaultError): self.migrate()
    def test_inherited_ack_and_release(self):
        pin=self.migrate(); runner=self.root/'runner'; runner.mkdir(); lease,_=self.new.claim(runner,pin)
        payload={'chat_id':'123','text':'synthetic'}; self.new.begin(lease,'op','sendMessage',payload); self.new.gate(lease,'op','sendMessage',payload)
        self.new.acknowledge(lease,'op',{'message_id':42}); pin=self.new.inspect()[0]
        self.assertEqual(self.new.recovery_evidence(pin)['journal']['op']['receipts'],[42]); self.assertRaises(VaultError,self.new.rollback_to_legacy,pin,reviewed=True)
        pin=self.new.release(runner,lease,pin,reviewed_operations=['op']); back=self.new.rollback_to_legacy(pin,reviewed=True)
        self.assertEqual(self.legacy.recovery_evidence(back)['journal']['op']['receipts'],[42])
    def test_migration_fault_rolls_back(self):
        with patch.object(self.new,'_cas',side_effect=OSError('fixture')),self.assertRaises(OSError): self.migrate()
        self.assertEqual(self.legacy.inspect()[0],self.pin); self.migrate()
    def test_expiry_during_write(self):
        pin=self.migrate(); runner=self.root/'runner'; runner.mkdir(); lease,_=self.new.claim(runner,pin,ttl_ms=1000); old=self.new.inspect()[0]; original=self.new.codec.encode
        def slow(*a,**k):
            result=original(*a,**k); self.now+=1000; return result
        with patch.object(self.new.codec,'encode',side_effect=slow),self.assertRaises(VaultError): self.new.begin(lease,'op','sendMessage',{'chat_id':'123','text':'test'})
        self.assertEqual(self.new.inspect()[0],old)
