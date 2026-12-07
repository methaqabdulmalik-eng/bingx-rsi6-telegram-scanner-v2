"""Real PG historical audit and admission-only proactive rotation."""
import json
import unittest
from unittest.mock import patch
from tools import rotation_fixture_tests as baseline
from tools.admission_tests import observation
from tools.postgres_tests import admin
from tools.dynamic_fifo_tests import TOKEN
from delta_ledger import LedgerError
from segment_history_fixture import audit_history,AdmissionRotationController

class HistoryTests(unittest.TestCase):
    setUp=baseline.RotationTests.setUp
    tearDown=baseline.RotationTests.tearDown
    alert=baseline.RotationTests.alert
    export=baseline.RotationTests.export
    save=baseline.RotationTests.save
    path=baseline.RotationTests.path
    checkpoint=baseline.RotationTests.checkpoint
    admit=baseline.RotationTests.admit
    settled=baseline.RotationTests.settled
    segment=baseline.RotationTests.segment
    ready=baseline.RotationTests.ready
    turn=baseline.RotationTests.turn
    reopen=baseline.RotationTests.reopen

    def controller(self,cp,w,p):
        return AdmissionRotationController(w,p,self.reviewer,admin,
                    lambda r:self.reopen(cp,r),reserve_events=1,reviewed=True)

    def submit(self,c,i,**kw):
        return c.admit(TOKEN,format(i,'064x'),observation('LOAD'+str(i)+'-USDT',50),
                       reviewed=True,**kw)

    def sql(self,statement,args):
        db=admin()
        try:
            with db:
                with db.cursor() as cur: cur.execute(statement,args)
        finally: db.close()

    def test_proactive_rotations_preserve_all_admissions(self):
        cp,w,p=self.ready()
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',3):
            c=self.controller(cp,w,p)
            for i in range(1,8): self.submit(c,i)
            result=audit_history(c.w,c.pin,reviewed=True)
            self.assertEqual(result['rotations'],3)
            self.assertEqual(result['closed_events'],6)
            self.assertEqual(result['active_events'],1)
            self.assertEqual(c.pin.revision,p.revision+10)
            self.assertEqual(len(c.w.fifo_view(c.pin)['queue']['items']),7)
            self.assertEqual(len(c.w.fifo_view(c.pin)['history']),1)
            print('F73_AUTO_ROTATION_METRICS '+json.dumps(result,sort_keys=True),flush=True)

    def test_known_submission_does_not_rotate(self):
        cp,w,p=self.ready()
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',2):
            c=self.controller(cp,w,p)
            snap=observation('LOAD1-USDT',50)
            sid=format(1,'064x')
            q,e=c.admit(TOKEN,sid,snap,reviewed=True)
            self.assertEqual(c.admit(TOKEN,sid,dict(snap),reviewed=True),(q,e))
            self.assertEqual(audit_history(c.w,c.pin,reviewed=True)['rotations'],0)

    def test_known_submission_with_changed_payload_fails_without_rotation(self):
        cp,w,p=self.ready()
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',2):
            c=self.controller(cp,w,p)
            snap=observation('LOAD1-USDT',50)
            sid=format(1,'064x')
            q,e=c.admit(TOKEN,sid,snap,reviewed=True)
            changed=dict(snap,signal_price='12.4')
            with self.assertRaisesRegex(LedgerError,'submission ID payload mismatch'):
                c.admit(TOKEN,sid,changed,reviewed=True)
            self.assertTrue(c.stopped)
            self.assertEqual(c.pin,q)
            self.assertEqual(audit_history(c.w,q,reviewed=True)['rotations'],0)
            self.assertEqual(len(c.w.fifo_view(q)['queue']['items']),1)
            self.assertEqual(c.w.fifo_view(q)['submissions'][sid]['entry_id'],e)

    def test_closed_event_corruption_detected_and_blocks_next_rotation(self):
        cp,w,p=self.ready(); p,_=self.admit(w,p,1); r=self.turn(w,p)
        q=self.reopen(cp,r); end,_=self.admit(q,r,2)
        self.sql('UPDATE f73_fixture.event SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s AND revision=%s',(self.scope,p.revision))
        self.assertEqual(q.segment_view(end)['active_events'],1)
        with self.assertRaises(LedgerError): audit_history(q,end,reviewed=True)
        with self.assertRaises(LedgerError): self.turn(q,end)

    def test_closed_marker_deletion_detected(self):
        cp,w,p=self.ready(); p,_=self.admit(w,p,1); r=self.turn(w,p)
        q=self.reopen(cp,r); p,_=self.admit(q,r,2); r2=self.turn(q,p)
        q=self.reopen(cp,r2)
        self.sql('DELETE FROM f73_fixture.rotation WHERE scope=%s AND revision=%s',(self.scope,r.revision))
        with self.assertRaises(LedgerError): audit_history(q,r2,reviewed=True)

    def test_ambiguous_rotation_stops_without_admitting(self):
        cp,w,p=self.ready()
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',2):
            c=self.controller(cp,w,p); self.submit(c,1)
            pins=[]
            def lost(stage,pin):
                if stage=='after_commit':
                    pins.append(pin); raise OSError('lost rotation response')
            with self.assertRaises(OSError): self.submit(c,2,_rotation_fault=lost)
            self.assertTrue(c.stopped)
            with self.assertRaises(LedgerError): self.submit(c,2)
            q=self.reopen(cp,pins[0])
            self.assertEqual(len(q.fifo_view(pins[0])['queue']['items']),1)
            self.assertEqual(audit_history(q,pins[0],reviewed=True)['rotations'],1)

    def test_ambiguous_admission_stops_no_retry(self):
        cp,w,p=self.ready(); c=self.controller(cp,w,p); pins=[]
        def lost(stage,pin):
            if stage=='after_commit':
                pins.append(pin); raise OSError('lost admission response')
        with self.assertRaises(OSError): self.submit(c,1,_fault=lost)
        self.assertTrue(c.stopped)
        with self.assertRaises(LedgerError): self.submit(c,1)
        self.assertEqual(len(w.fifo_view(pins[0])['queue']['items']),1)

    def test_unresolved_state_stops_proactive_rotation(self):
        cp,w,p=self.ready(); p,_=self.admit(w,p,1,observation('B-USDT'))
        p=w.advance(p,TOKEN,reviewed=True)
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',3):
            c=self.controller(cp,w,p)
            with self.assertRaises(LedgerError): self.submit(c,2)
            self.assertTrue(c.stopped)
            self.assertEqual(w.segment_view(p)['active_events'],2)

    def test_missing_archive_and_explicit_review(self):
        cp,w,p=self.ready()
        with self.assertRaises(LedgerError): audit_history(w,p)
        self.path().unlink()
        with self.assertRaises(LedgerError): audit_history(w,p,reviewed=True)

if __name__=='__main__': unittest.main(verbosity=2)
