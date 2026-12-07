"""Isolated PostgreSQL review inventory regressions."""
import unittest
from unittest.mock import patch
from tools import retained_rotation_tests as baseline
from tools.dynamic_fifo_tests import TOKEN,P
from tools.admission_tests import observation
from tools.manual_admission_tests import update
from delta_ledger import LedgerError
from uncertainty_review_fixture import review_inventory

class InventoryTests(unittest.TestCase):
    setUp=baseline.RetainedTests.setUp
    tearDown=baseline.RetainedTests.tearDown
    alert=baseline.RetainedTests.alert
    export=baseline.RetainedTests.export
    save=baseline.RetainedTests.save
    path=baseline.RetainedTests.path
    checkpoint=baseline.RetainedTests.checkpoint
    admit=baseline.RetainedTests.admit
    settled=baseline.RetainedTests.settled
    segment=baseline.RetainedTests.segment
    ready=baseline.RetainedTests.ready
    turn=baseline.RetainedTests.turn
    reopen=baseline.RetainedTests.reopen
    guarded=baseline.RetainedTests.guarded
    controller=baseline.RetainedTests.controller
    attempt=baseline.RetainedTests.attempt
    child=baseline.RetainedTests.child
    stop=staticmethod(baseline.RetainedTests.stop)
    registered=baseline.RetainedTests.registered
    recover=baseline.RetainedTests.recover
    new_attempt=baseline.RetainedTests.new_attempt
    expose_manual=baseline.RetainedTests.expose_manual
    opted=baseline.RetainedTests.opted
    held=baseline.RetainedTests.held

    def test_explicit_read_only_and_deterministic(self):
        cp,w,p,old=self.opted()
        with self.assertRaises(LedgerError): review_inventory(w,p)
        a=review_inventory(w,p,reviewed=True)
        self.assertEqual(a,review_inventory(w,p,reviewed=True))
        self.assertEqual(a['rows'],[])
        for key in ('authorized_to_send','authorized_to_delete','authorized_to_release'):
            self.assertIs(a[key],False)

    def test_active_exposure_and_stale_pin(self):
        cp,w,p,old=self.opted()
        p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); c.advance(TOKEN,reviewed=True)
        self.attempt(c,'intent',P); prior=c.pin
        self.attempt(c,'expose',P)
        with self.assertRaises(LedgerError): review_inventory(w,prior,reviewed=True)
        a=review_inventory(w,c.pin,reviewed=True)
        self.assertEqual([(r['kind'],r['phase']) for r in a['rows']],[('alert','exposed')])
        self.assertEqual(a['revision'],c.pin.revision)

    def test_quarantine_retained_after_rotation(self):
        cp,w,p,at,new=self.held()
        a=review_inventory(w,p,reviewed=True)
        self.assertEqual([(r['kind'],r['phase']) for r in a['rows']],[('quarantine','uncertain')])
        r=self.turn(w,p); z=self.reopen(cp,r)
        b=review_inventory(z,r,reviewed=True)
        self.assertEqual(a['rows'],b['rows'])
        self.assertNotEqual(a['inventory_sha'],b['inventory_sha'])
        self.assertFalse(b['authorized_to_send'])

    def test_manual_unknown_remains_reviewable(self):
        cp,w,p,old=self.opted()
        p,_=w.ingest_manual(p,TOKEN,self.signer,[update(2,12)],reviewed=True)
        cmd=w.next_copy(p,TOKEN)[0]; p=w.append(p,cmd); p=self.expose_manual(w,p,cmd)
        q,at,new=self.recover(w,p,old)
        a=review_inventory(w,q,reviewed=True)
        self.assertIn(('manual_record','uncertain'),[(r['kind'],r['phase']) for r in a['rows']])
        self.assertIn(('copy','interrupted'),[(r['kind'],r['phase']) for r in a['rows']])
        r=self.turn(w,q); z=self.reopen(cp,r)
        self.assertEqual(a['rows'],review_inventory(z,r,reviewed=True)['rows'])
        with patch.object(z,'_now',return_value=at+1):
            self.assertIsNone(z.next_copy(r,baseline.NEW))

if __name__=='__main__': unittest.main(verbosity=2)
