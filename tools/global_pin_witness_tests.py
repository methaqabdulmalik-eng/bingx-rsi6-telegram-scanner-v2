"""PG witness fixture tests, separate role but same physical server."""
import json
import unittest
from tools import retained_rotation_tests as baseline
from tools.postgres_tests import connect,admin,client
from tools.dynamic_fifo_tests import TOKEN
from tools.admission_tests import observation
from delta_ledger import LedgerError
from global_pin_witness_fixture import GlobalPinWitness
from segmented_fixture_ledger import GlobalPin
from lease_boundary_fixture import enable_policy

def observer(): return connect('f75_observer')

class WitnessTests(unittest.TestCase):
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

    def setup_witness(self):
        cp,w,p=self.guarded()
        v=GlobalPinWitness(observer,self.scope,b'W'*32,synthetic_only=True)
        v.initialize(w,p,reviewed=True)
        return cp,w,p,v

    def test_prepare_confirm_reopen_and_rotation(self):
        cp,w,p,v=self.setup_witness()
        def prepare(stage,pin):
            if stage=='before_commit': v.prepare(p,pin,reviewed=True)
        q,_=self.admit(w,p,1,_fault=prepare)
        with self.assertRaises(LedgerError): v.current()
        self.assertEqual(v.confirm(w,q,reviewed=True),q)
        def rotate_prepare(stage,pin):
            if stage=='before_commit': v.prepare(q,pin,reviewed=True)
        r=self.turn(w,q,_fault=rotate_prepare)
        z=self.reopen(cp,r)
        self.assertEqual(v.confirm(z,r,reviewed=True),r)
        v2=GlobalPinWitness(observer,self.scope,b'W'*32,synthetic_only=True)
        self.assertEqual(v2.verify_current(z,reviewed=True)['pin'],r)
        print('F75_WITNESS_METRICS '+json.dumps(dict(confirmed_revision=r.revision,
              confirmed_transitions=2,physical_independence=False,authorized_to_send=False)),flush=True)

    def test_uncommitted_pending_blocks_no_fallback(self):
        cp,w,p,v=self.setup_witness()
        def fail(stage,pin):
            if stage=='before_commit':
                v.prepare(p,pin,reviewed=True)
                raise OSError('primary rollback')
        with self.assertRaises(OSError): self.admit(w,p,1,_fault=fail)
        old,pending,config=v.evidence()
        self.assertEqual(old,p)
        self.assertEqual(w.segment_view(p)['active_events'],0)
        with self.assertRaises(LedgerError): v.confirm(w,pending,reviewed=True)
        with self.assertRaises(LedgerError): v.verify_current(w,reviewed=True)
        self.assertEqual(v.evidence(),(old,pending,config))

    def test_lost_primary_reply_reconciled_only_exact_pending(self):
        cp,w,p,v=self.setup_witness()
        def fail(stage,pin):
            if stage=='before_commit': v.prepare(p,pin,reviewed=True)
            if stage=='after_commit': raise OSError('lost primary reply')
        with self.assertRaises(OSError): self.admit(w,p,1,_fault=fail)
        old,q,config=v.evidence()
        with self.assertRaises(LedgerError): v.confirm(w,GlobalPin(q.revision,'f'*64),reviewed=True)
        self.assertEqual(v.confirm(self.segment(cp),q,reviewed=True),q)
        self.assertEqual(v.current(),q)

    def test_out_of_band_primary_advance_detected(self):
        cp,w,p,v=self.setup_witness()
        q,_=self.admit(w,p,1)
        with self.assertRaises(LedgerError): v.verify_current(w,reviewed=True)
        self.assertEqual(v.current(),p)

    def test_policy_change_detected_at_same_global_pin(self):
        cp,w,p,v=self.setup_witness()
        enable_policy(w,p,admin,reviewed=True)
        with self.assertRaisesRegex(LedgerError,'configuration mismatch'):
            v.verify_current(w,reviewed=True)
        self.assertEqual(v.current(),p)

    def test_wrong_key_and_role_separation(self):
        cp,w,p,v=self.setup_witness()
        wrong=GlobalPinWitness(observer,self.scope,b'X'*32,synthetic_only=True)
        with self.assertRaises(LedgerError): wrong.current()
        import psycopg2
        for fn,sql in ((client,'SELECT body FROM f75_witness.pin'),
                       (observer,'SELECT blob FROM f73_fixture.event'),
                       (observer,'DELETE FROM f75_witness.pin')):
            db=fn()
            try:
                with db.cursor() as cur:
                    with self.assertRaises(psycopg2.errors.InsufficientPrivilege): cur.execute(sql)
            finally: db.rollback(); db.close()

    def test_stale_prepare_and_duplicate_bootstrap(self):
        cp,w,p,v=self.setup_witness()
        with self.assertRaises(LedgerError):
            v.prepare(p,GlobalPin(p.revision+2,'f'*64),reviewed=True)
        def prepare(stage,pin):
            if stage=='before_commit': v.prepare(p,pin,reviewed=True)
        q,_=self.admit(w,p,1,_fault=prepare)
        with self.assertRaises(LedgerError): v.prepare(p,q,reviewed=True)
        v.confirm(w,q,reviewed=True)
        with self.assertRaises(LedgerError): v.prepare(p,q,reviewed=True)
        import psycopg2
        with self.assertRaises(psycopg2.errors.UniqueViolation): v.initialize(w,q,reviewed=True)
        self.assertEqual(v.current(),q)

if __name__=='__main__': unittest.main(verbosity=2)
