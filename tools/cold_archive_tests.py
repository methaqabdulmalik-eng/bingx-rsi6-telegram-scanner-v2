"""Real PostgreSQL export plus offline authenticated archive replay."""
import json
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools import parallel_manual_tests as baseline
from tools.postgres_tests import client,KEY
from tools.admission_tests import observation
from tools.dynamic_fifo_tests import P,V,TOKEN
from delta_ledger import LedgerError,canonical,MAX_EVENTS,MAX_TOTAL_BYTES
from parallel_manual_ledger import ParallelManualLedger
from cold_archive import export_archive,verify_archive,archive_inventory,_binding
from attempt_dispatch_fixture import ScriptedTransport
from manual_copy_fixture import ManualScript
from original_manual_fixture import run_original_manual

class ArchiveTests(unittest.TestCase):
    setUp=baseline.ParallelTests.setUp
    tearDown=baseline.ParallelTests.tearDown
    alert=baseline.ParallelTests.alert

    def export(self):
        return export_archive(self.v,self.c.pin,self.reviewer,reviewed=True)

    def resign(self,raw):
        return self.reviewer.sign(_binding(self.scope,self.c.pin,raw)).hex()

    def test_exact_offline_replay_without_database(self):
        self.assertTrue(self.c.dispatch(self.signer,self.alert()).run()['initial_acks_complete'])
        self.c.settle()
        raw,sig,inv=self.export()
        self.assertEqual(inv['settled_alerts'],1)
        self.assertEqual(inv['manual_records'],1)
        self.assertEqual(inv['unresolved'],[])
        self.assertEqual(inv['event_slots_remaining'],MAX_EVENTS-self.c.pin.revision)
        self.assertEqual(inv['event_bytes_remaining'],MAX_TOTAL_BYTES-inv['encrypted_event_bytes'])
        with patch.object(self.v,'connect',side_effect=AssertionError('offline replay must not connect')):
            self.assertEqual(verify_archive(self.v,self.c.pin,raw,sig),inv)
        self.assertFalse(inv['authorized_to_delete'])
        self.assertFalse(inv['authorized_to_send'])
        self.assertNotIn(TOKEN.encode(),raw)

    def test_export_never_changes_pin_or_event_bytes(self):
        old=self.c.pin
        raw,sig,inv=self.export()
        self.assertEqual(archive_inventory(self.v,old),inv)
        self.assertEqual(self.export(),(raw,sig,inv))
        self.assertEqual(self.c.pin,old)

    def test_modified_ciphertext_even_with_valid_review_signature(self):
        raw,sig,inv=self.export()
        doc=json.loads(raw)
        row=doc['events'][0]
        row[3]=('B' if row[3][0]=='A' else 'A')+row[3][1:]
        bad=canonical(doc)
        with self.assertRaises(LedgerError): verify_archive(self.v,self.c.pin,bad,self.resign(bad))

    def test_missing_and_reordered_events_rejected(self):
        raw,_,_=self.export()
        doc=json.loads(raw); doc['events'].pop()
        bad=canonical(doc)
        with self.assertRaises(LedgerError): verify_archive(self.v,self.c.pin,bad,self.resign(bad))
        doc=json.loads(raw); doc['events'][0],doc['events'][1]=doc['events'][1],doc['events'][0]
        bad=canonical(doc)
        with self.assertRaises(LedgerError): verify_archive(self.v,self.c.pin,bad,self.resign(bad))

    def test_wrong_signature_or_scope(self):
        raw,sig,_=self.export()
        with self.assertRaises(LedgerError): verify_archive(self.v,self.c.pin,raw,'0'*128)
        other=ParallelManualLedger(client,'fixture/other',KEY,self.signer.public_key(),
                                   self.reviewer.public_key(),synthetic_only=True)
        with self.assertRaises(LedgerError): verify_archive(other,self.c.pin,raw,sig)
        with self.assertRaises(LedgerError):
            export_archive(self.v,self.c.pin,Ed25519PrivateKey.generate(),reviewed=True)

    def test_stale_pin_never_authorizes_current_archive(self):
        old=self.c.pin
        raw,sig,_=self.export()
        self.c.admit('b'*64,observation('B-USDT'))
        with self.assertRaises(LedgerError): export_archive(self.v,old,self.reviewer,reviewed=True)
        with self.assertRaises(LedgerError): verify_archive(self.v,self.c.pin,raw,sig)
        self.assertEqual(verify_archive(self.v,old,raw,sig)['revision'],old.revision)

    def test_unknown_manual_preserved_and_inventory_blocked(self):
        t=ManualScript([dict(kind='unknown',receipts=[])])
        self.assertTrue(run_original_manual(self.c,self.signer,t,reviewed=True))
        raw,sig,inv=self.export()
        self.assertIn('unresolved_manual_record',inv['unresolved'])
        self.assertIn('active_alert',inv['unresolved'])
        self.assertEqual(verify_archive(self.v,self.c.pin,raw,sig),inv)

    def test_export_refuses_unreviewed_and_oversize(self):
        with self.assertRaises(LedgerError): export_archive(self.v,self.c.pin,self.reviewer)
        before=self.c.pin
        with patch('cold_archive.MAX_ARCHIVE_BYTES',10):
            with self.assertRaises(LedgerError): self.export()
        self.assertEqual(self.c.pin,before)
        self.assertEqual(archive_inventory(self.v,before)['revision'],before.revision)

if __name__=='__main__': unittest.main(verbosity=2)
