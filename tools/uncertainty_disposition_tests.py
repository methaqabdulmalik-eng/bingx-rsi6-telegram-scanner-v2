"""Real isolated PG signed retention checks; no provider network."""
import unittest
from unittest.mock import patch
from tools import uncertainty_review_tests as baseline
from tools.retained_rotation_tests import NEW
from delta_ledger import LedgerError,sha
from uncertainty_review_fixture import review_inventory
from uncertainty_disposition_fixture import record_retention,disposition_view,review_body

class RetentionTests(unittest.TestCase):
    setUp=baseline.InventoryTests.setUp
    tearDown=baseline.InventoryTests.tearDown
    alert=baseline.InventoryTests.alert
    export=baseline.InventoryTests.export
    save=baseline.InventoryTests.save
    path=baseline.InventoryTests.path
    checkpoint=baseline.InventoryTests.checkpoint
    admit=baseline.InventoryTests.admit
    settled=baseline.InventoryTests.settled
    segment=baseline.InventoryTests.segment
    ready=baseline.InventoryTests.ready
    turn=baseline.InventoryTests.turn
    reopen=baseline.InventoryTests.reopen
    guarded=baseline.InventoryTests.guarded
    controller=baseline.InventoryTests.controller
    attempt=baseline.InventoryTests.attempt
    child=baseline.InventoryTests.child
    stop=staticmethod(baseline.InventoryTests.stop)
    registered=baseline.InventoryTests.registered
    recover=baseline.InventoryTests.recover
    new_attempt=baseline.InventoryTests.new_attempt
    expose_manual=baseline.InventoryTests.expose_manual
    opted=baseline.InventoryTests.opted
    held=baseline.InventoryTests.held

    def target(self,w,p):
        return review_inventory(w,p,reviewed=True)['rows'][0]

    def record(self,w,p,row,**kw):
        return record_retention(w,p,NEW,row,sha(b'synthetic review note'),self.reviewer,
                                reviewed=True,**kw)

    def test_retains_original_and_survives_rotation(self):
        cp,w,p,at,new=self.held()
        before=w.fifo_view(p); row=self.target(w,p)
        with patch.object(w,'_now',return_value=at+2):
            q=self.record(w,p,row)
        self.assertEqual(w.fifo_view(q),before)
        v=disposition_view(w,q,reviewed=True)
        self.assertEqual(len(v['reviews']),1)
        self.assertFalse(v['authorized_to_send'])
        self.assertFalse(v['authorized_to_release'])
        self.assertFalse(v['authorized_to_delete'])
        self.assertEqual(self.target(w,q),row)
        r=self.turn(w,q); z=self.reopen(cp,r)
        self.assertEqual(disposition_view(z,r,reviewed=True),v)
        self.assertEqual(z.fifo_view(r),before)

    def test_duplicate_and_stale_pin_denied(self):
        cp,w,p,at,new=self.held(); row=self.target(w,p)
        with patch.object(w,'_now',return_value=at+2):
            q=self.record(w,p,row)
            for old in (p,q):
                with self.assertRaises(LedgerError): self.record(w,old,row)
        self.assertEqual(len(disposition_view(w,q,reviewed=True)['reviews']),1)

    def test_wrong_reviewer_and_row_denied(self):
        cp,w,p,at,new=self.held(); row=self.target(w,p)
        with patch.object(w,'_now',return_value=at+2):
            with self.assertRaises(LedgerError):
                record_retention(w,p,NEW,row,sha(b'note'),self.signer,reviewed=True)
            with self.assertRaises(LedgerError):
                self.record(w,p,dict(row,row_sha='a'*64))
        self.assertEqual(disposition_view(w,p,reviewed=True)['reviews'],{})

    def test_signature_and_inventory_binding(self):
        cp,w,p,at,new=self.held(); row=self.target(w,p)
        inventory=review_inventory(w,p,reviewed=True)
        cmd=dict(kind='checkpoint',action='review_uncertainty_retention',epoch=2,token=NEW,
                 target=row,inventory_sha=inventory['inventory_sha'],
                 disposition='retain_unknown',evidence_sha=sha(b'note'))
        cmd['signature']=self.reviewer.sign(review_body(self.scope,p,cmd)).hex()
        with patch.object(w,'_now',return_value=at+2):
            with self.assertRaises(LedgerError):
                w.append(p,dict(cmd,evidence_sha=sha(b'changed')))
            invalid=dict(cmd,inventory_sha='b'*64)
            invalid['signature']=self.reviewer.sign(review_body(self.scope,p,invalid)).hex()
            with self.assertRaises(LedgerError): w.append(p,invalid)
        self.assertEqual(disposition_view(w,p,reviewed=True)['reviews'],{})

    def test_rollback_preserves_evidence(self):
        cp,w,p,at,new=self.held(); row=self.target(w,p)
        def fault(stage,pin):
            if stage=='before_commit': raise OSError('fixture rollback')
        with patch.object(w,'_now',return_value=at+2):
            with self.assertRaises(OSError): self.record(w,p,row,_fault=fault)
        self.assertEqual(self.target(w,p),row)
        self.assertEqual(disposition_view(w,p,reviewed=True)['reviews'],{})

if __name__=='__main__': unittest.main(verbosity=2)
