"""Real PG read-only checkpoint and suffix equivalence tests."""
import json
import time
import unittest
from unittest.mock import patch
from tools import cold_archive_store_tests as baseline
from tools.admission_tests import observation
from tools.postgres_tests import admin,client,KEY
from delta_ledger import LedgerError,Pin,GENESIS
from cold_archive import archive_inventory
from replay_checkpoint import create_checkpoint,suffix_inventory
from manual_copy_fixture import ManualScript
from original_manual_fixture import run_original_manual

class ReplayCheckpointTests(unittest.TestCase):
    setUp=baseline.ArchiveStoreTests.setUp
    tearDown=baseline.ArchiveStoreTests.tearDown
    alert=baseline.ArchiveStoreTests.alert
    export=baseline.ArchiveStoreTests.export
    save=baseline.ArchiveStoreTests.save
    path=baseline.ArchiveStoreTests.path

    def checkpoint(self):
        self.save()
        pin=self.c.pin
        blob,sig=create_checkpoint(self.v,pin,self.store,self.reviewer,reviewed=True)
        return pin,blob,sig

    def verify(self,cp,expected=None):
        p,b,s=cp
        return suffix_inventory(self.v,p,expected or self.c.pin,b,s,reviewed=True)

    def test_empty_suffix_matches_full_replay(self):
        cp=self.checkpoint()
        with patch.object(self.v,'_apply_event',wraps=self.v._apply_event) as apply:
            result=self.verify(cp)
            self.assertEqual(apply.call_count,0)
        self.assertEqual(result,archive_inventory(self.v,self.c.pin))
        self.assertFalse(result['authorized_to_send'])
        self.assertFalse(result['authorized_to_delete'])

    def test_suffix_preserves_alert_and_manual_receipts(self):
        cp=self.checkpoint()
        self.assertTrue(self.c.dispatch(self.signer,self.alert()).run()['initial_acks_complete'])
        self.c.settle()
        t=ManualScript([dict(kind='ack',receipts=[101])])
        self.assertTrue(run_original_manual(self.c,self.signer,t,reviewed=True))
        with patch.object(self.v,'_apply_event',wraps=self.v._apply_event) as apply:
            result=self.verify(cp)
            self.assertEqual(apply.call_count,self.c.pin.revision-cp[0].revision)
        self.assertEqual(result,archive_inventory(self.v,self.c.pin))
        self.assertEqual(result['settled_alerts'],1)
        self.assertEqual(result['unresolved'],[])

    def test_unknown_manual_remains_unresolved(self):
        cp=self.checkpoint()
        t=ManualScript([dict(kind='unknown',receipts=[])])
        self.assertTrue(run_original_manual(self.c,self.signer,t,reviewed=True))
        result=self.verify(cp)
        self.assertIn('unresolved_manual_record',result['unresolved'])
        self.assertEqual(result,archive_inventory(self.v,self.c.pin))

    def test_checkpoint_requires_saved_exact_archive(self):
        with self.assertRaises(LedgerError):
            create_checkpoint(self.v,self.c.pin,self.store,self.reviewer,reviewed=True)
        cp=self.checkpoint()
        self.c.admit('b'*64,observation('B-USDT'))
        with self.assertRaises(LedgerError):
            create_checkpoint(self.v,self.c.pin,self.store,self.reviewer,reviewed=True)

    def test_tampered_blob_and_signature_denied(self):
        p,b,s=self.checkpoint()
        bad=b[:-1]+bytes([b[-1]^1])
        for item in ((p,bad,s),(p,b,'0'*128),(GENESIS,b,s)):
            with self.assertRaises(LedgerError): self.verify(item)

    def test_stale_current_pin_denied(self):
        cp=self.checkpoint()
        self.c.admit('b'*64,observation('B-USDT'))
        with self.assertRaises(LedgerError): self.verify(cp,cp[0])
        self.assertEqual(self.verify(cp),archive_inventory(self.v,self.c.pin))

    def test_tampered_suffix_detected(self):
        cp=self.checkpoint()
        self.c.admit('b'*64,observation('B-USDT'))
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('UPDATE f63_candidate.event SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s AND revision=%s',
                                (self.scope,self.c.pin.revision))
        finally: db.close()
        with self.assertRaises(LedgerError): self.verify(cp)

    def test_replay_measurement_and_no_capacity_reclaim(self):
        for i in range(1,17):
            self.c.admit(format(i,'064x'),observation('CHECK'+str(i)+'-USDT',50))
        cp=self.checkpoint()
        for i in range(17,21):
            self.c.admit(format(i,'064x'),observation('CHECK'+str(i)+'-USDT',50))
        elapsed={}
        results={}
        for name,fn in [('full',lambda:archive_inventory(self.v,self.c.pin)),
                        ('suffix',lambda:self.verify(cp))]:
            tick=time.perf_counter_ns()
            results[name]=fn()
            elapsed[name]=round((time.perf_counter_ns()-tick)/1e6,3)
        self.assertEqual(results['full'],results['suffix'])
        self.assertEqual(results['full']['revision'],self.c.pin.revision)
        print('F7_CHECKPOINT_METRICS '+json.dumps(dict(elapsed_ms=elapsed,
              base_revision=cp[0].revision,current_revision=self.c.pin.revision,
              suffix_events=self.c.pin.revision-cp[0].revision,
              checkpoint_bytes=len(cp[1]),capacity_reclaimed_bytes=0),sort_keys=True),flush=True)

if __name__=='__main__': unittest.main(verbosity=2)
