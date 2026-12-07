"""Isolated PG mandatory witness integration and failure tests."""
import json
import unittest
from unittest.mock import patch
from tools import global_pin_witness_tests as baseline
from tools.postgres_tests import admin,client
from tools.dynamic_fifo_tests import TOKEN
from tools.admission_tests import observation
from delta_ledger import LedgerError
from global_pin_witness_fixture import GlobalPinWitness
from mandatory_witness_fixture import enroll,bind
from lease_boundary_fixture import enable_policy

class MandatoryTests(unittest.TestCase):
    setUp=baseline.WitnessTests.setUp
    tearDown=baseline.WitnessTests.tearDown
    alert=baseline.WitnessTests.alert
    export=baseline.WitnessTests.export
    save=baseline.WitnessTests.save
    path=baseline.WitnessTests.path
    checkpoint=baseline.WitnessTests.checkpoint
    admit=baseline.WitnessTests.admit
    settled=baseline.WitnessTests.settled
    segment=baseline.WitnessTests.segment
    ready=baseline.WitnessTests.ready
    turn=baseline.WitnessTests.turn
    reopen=baseline.WitnessTests.reopen
    guarded=baseline.WitnessTests.guarded
    setup_witness=baseline.WitnessTests.setup_witness

    def mandatory(self):
        cp,w,p,v=self.setup_witness()
        enroll(w,p,v,admin,reopen=lambda r:self.reopen(cp,r),reviewed=True)
        return cp,w,p,v

    def test_append_and_rotation_confirm_without_callbacks(self):
        cp,w,p,v=self.mandatory()
        q,_=self.admit(w,p,1)
        self.assertEqual(v.current(),q)
        r=self.turn(w,q)
        self.assertEqual(v.current(),r)
        z=self.reopen(cp,r)
        bind(z,r,v,reopen=lambda k:self.reopen(cp,k),reviewed=True)
        end,_=self.admit(z,r,2)
        self.assertEqual(v.verify_current(z,reviewed=True)['pin'],end)
        print('F75_MANDATORY_METRICS '+json.dumps(dict(confirmed_transitions=3,
              global_revision=end.revision,physical_independence=False,
              authorized_to_send=False)),flush=True)

    def test_unbound_reopen_cannot_append_or_rotate(self):
        cp,w,p,v=self.mandatory()
        q,_=self.admit(w,p,1)
        z=self.segment(cp)
        with self.assertRaises(LedgerError): self.admit(z,q,2)
        with self.assertRaises(LedgerError): self.turn(z,q)
        self.assertEqual(v.current(),q)
        self.assertEqual(z.segment_view(q)['active_events'],1)

    def test_prepare_failure_rolls_back_primary(self):
        cp,w,p,v=self.mandatory()
        with patch.object(v,'prepare',side_effect=OSError('witness unavailable')):
            with self.assertRaises(OSError): self.admit(w,p,1)
        self.assertEqual(v.current(),p)
        self.assertEqual(w.segment_view(p)['active_events'],0)

    def test_postprepare_expiry_blocks_pending_and_no_retry(self):
        cp,w,p,v=self.mandatory(); expiry=w.inspect(p)['expiry']
        # Admission calls _now once before append, then twice inside append.
        with patch.object(w,'_now',side_effect=[expiry-1,expiry-1,expiry]):
            with self.assertRaisesRegex(LedgerError,'lease changed'):
                self.admit(w,p,1)
        old,q,config=v.evidence()
        self.assertEqual(old,p); self.assertIsNotNone(q)
        self.assertEqual(w.segment_view(p)['active_events'],0)
        with self.assertRaises(LedgerError): self.admit(w,p,2)
        with self.assertRaises(LedgerError): v.confirm(w,q,reviewed=True)

    def test_confirm_failure_recovers_exact_commit_only(self):
        cp,w,p,v=self.mandatory()
        with patch.object(v,'confirm',side_effect=OSError('witness reply lost')):
            with self.assertRaises(OSError): self.admit(w,p,1)
        old,q,_=v.evidence()
        self.assertEqual(old,p)
        with self.assertRaises(LedgerError): self.admit(w,q,2)
        z=self.segment(cp)
        self.assertEqual(v.confirm(z,q,reviewed=True),q)
        bind(z,q,v,reviewed=True)
        r,_=self.admit(z,q,2)
        self.assertEqual(v.current(),r)

    def test_lost_rotation_reply_needs_exact_reopen(self):
        cp,w,p,v=self.mandatory()
        q,_=self.admit(w,p,1)
        def lost(stage,pin):
            if stage=='after_commit': raise OSError('lost rotation reply')
        with self.assertRaises(OSError): self.turn(w,q,_fault=lost)
        old,r,_=v.evidence()
        self.assertEqual(old,q)
        z=self.reopen(cp,r)
        with self.assertRaises(LedgerError): bind(z,r,v,reviewed=True)
        v.confirm(z,r,reviewed=True)
        bind(z,r,v,reviewed=True)
        self.assertEqual(v.current(),r)

    def test_configuration_frozen_and_marker_permissions(self):
        cp,w,p,v=self.mandatory()
        with self.assertRaisesRegex(LedgerError,'configuration is frozen'):
            enable_policy(w,p,admin,reviewed=True)
        import psycopg2
        db=client()
        try:
            with db.cursor() as cur:
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    cur.execute('DELETE FROM f73_fixture.witness_required WHERE scope=%s',(self.scope,))
        finally: db.rollback(); db.close()
        self.assertEqual(v.verify_current(w,reviewed=True)['pin'],p)

    def test_controller_carries_binding_after_automatic_rotation(self):
        cp,w,p,v=self.mandatory()
        from lifecycle_rotation_fixture import LifecycleRotationController
        c=LifecycleRotationController(w,p,self.reviewer,admin,lambda r:self.reopen(cp,r),reviewed=True)
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',1):
            q,_=c.admit(TOKEN,'b'*64,observation('B-USDT',50),reviewed=True)
            r,_=c.admit(TOKEN,'c'*64,observation('C-USDT',50),reviewed=True)
            self.assertEqual(r.revision,q.revision+2)
            self.assertEqual(v.current(),r)
            self.assertEqual(c.w.segment_view(r)['active_events'],1)

if __name__=='__main__': unittest.main(verbosity=2)
