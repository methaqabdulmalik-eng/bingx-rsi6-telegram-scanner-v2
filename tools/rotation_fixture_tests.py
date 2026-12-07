"""Real PostgreSQL explicit rotation and stale writer tests."""
import json
import unittest
from unittest.mock import patch
from tools import segmented_fixture_tests as baseline
from tools.admission_tests import observation
from tools.postgres_tests import admin,client,KEY
from tools.dynamic_fifo_tests import TOKEN
from tools.manual_admission_tests import update
from delta_ledger import LedgerError
from rotating_segment_ledger import rotate,RotatingSegmentLedger

class RotationTests(unittest.TestCase):
    setUp=baseline.SegmentTests.setUp
    tearDown=baseline.SegmentTests.tearDown
    alert=baseline.SegmentTests.alert
    export=baseline.SegmentTests.export
    save=baseline.SegmentTests.save
    path=baseline.SegmentTests.path
    checkpoint=baseline.SegmentTests.checkpoint
    admit=baseline.SegmentTests.admit
    settled=baseline.SegmentTests.settled
    segment=baseline.SegmentTests.segment
    ready=baseline.SegmentTests.ready

    def turn(self,w,p,**kw):
        options=dict(reviewed=True); options.update(kw)
        return rotate(w,p,self.reviewer,admin,**options)

    def reopen(self,cp,r,expected=None):
        p,b,s=cp
        return RotatingSegmentLedger(client,self.scope,KEY,self.signer.public_key(),
                 self.reviewer.public_key(),base=p,store=self.store,blob=b,signature=s,
                 rotation=r,expected=expected or r,reviewed=True,synthetic_only=True)

    def test_multiple_rotations_at_small_capacity(self):
        cp,w,p=self.ready()
        start=p.revision
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',2):
            for n in range(3):
                old=w
                for j in range(2):
                    p,_=self.admit(w,p,10+n*2+j)
                with self.assertRaises(LedgerError): self.admit(w,p,100+n)
                before=w.fifo_view(p)
                r=self.turn(w,p)
                self.assertEqual(r.revision,p.revision+1)
                w=self.reopen(cp,r)
                self.assertEqual(w.fifo_view(r),before)
                self.assertEqual(w.segment_view(r)['active_events'],0)
                with self.assertRaises(LedgerError): old.fifo_view(r)
                p=r
        self.assertEqual(p.revision,start+9)
        self.assertEqual(len(w.fifo_view(p)['queue']['items']),6)
        db=admin()
        try:
            with db.cursor() as cur:
                cur.execute('SELECT count(*) FROM f73_fixture.event WHERE scope=%s',(self.scope,))
                self.assertEqual(cur.fetchone()[0],6)
                cur.execute('SELECT count(*) FROM f73_fixture.rotation WHERE scope=%s',(self.scope,))
                self.assertEqual(cur.fetchone()[0],3)
        finally: db.close()
        print('F73_ROTATION_METRICS '+json.dumps(dict(rotations=3,retained_closed_events=6,
                      global_revision=p.revision,active_events=0),sort_keys=True),flush=True)

    def test_receipts_offset_and_dedup_preserved(self):
        cp,w,p=self.ready()
        snap=observation('B-USDT',50)
        p,e=self.admit(w,p,1,snap)
        p,offset=w.ingest_manual(p,TOKEN,self.signer,[update(2,12)],reviewed=True)
        before=(w.fifo_view(p),w.copy_view(p),w.confirmation_view(p),w.manual_view(p))
        r=self.turn(w,p); q=self.reopen(cp,r)
        self.assertEqual((q.fifo_view(r),q.copy_view(r),q.confirmation_view(r),q.manual_view(r)),before)
        self.assertEqual(self.admit(q,r,1,snap),(r,e))
        self.assertFalse(q.inspect(r)['authorized_to_send'])
        end,_=self.admit(q,r,2)
        self.assertEqual(self.reopen(cp,r,end).fifo_view(end),q.fifo_view(end))

    def test_rollback_and_lost_response(self):
        cp,w,p=self.ready(); p,_=self.admit(w,p,1)
        def rollback(stage,pin):
            if stage=='before_commit': raise OSError('rollback')
        with self.assertRaises(OSError): self.turn(w,p,_fault=rollback)
        self.assertEqual(w.segment_view(p)['active_events'],1)
        pins=[]
        def lost(stage,pin):
            if stage=='after_commit':
                pins.append(pin); raise OSError('lost response')
        with self.assertRaises(OSError): self.turn(w,p,_fault=lost)
        with self.assertRaises(LedgerError): self.turn(w,p)
        self.assertEqual(self.reopen(cp,pins[0]).segment_view(pins[0])['active_events'],0)

    def test_stale_writer_and_empty_rotation_rejected(self):
        cp,w,p=self.ready()
        with self.assertRaises(LedgerError): self.turn(w,p)
        p,_=self.admit(w,p,1); r=self.turn(w,p); q=self.reopen(cp,r)
        with self.assertRaises(LedgerError): self.admit(w,p,2)
        with self.assertRaises(LedgerError): self.turn(q,r)
        end,_=self.admit(q,r,2)
        with self.assertRaises(LedgerError): self.turn(q,r)
        self.assertEqual(q.segment_view(end)['active_events'],1)

    def test_marker_tamper_and_adapter_permissions(self):
        cp,w,p=self.ready(); p,_=self.admit(w,p,1); r=self.turn(w,p)
        import psycopg2
        for sql in ('DELETE FROM f73_fixture.rotation WHERE scope=%s',
                    'UPDATE f73_fixture.head SET anchor=anchor WHERE scope=%s'):
            db=client()
            try:
                with db.cursor() as cur:
                    with self.assertRaises(psycopg2.errors.InsufficientPrivilege): cur.execute(sql,(self.scope,))
            finally: db.rollback(); db.close()
        q=self.reopen(cp,r)
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('UPDATE f73_fixture.rotation SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s',(self.scope,))
        finally: db.close()
        with self.assertRaises(LedgerError): q.segment_view(r)
        with self.assertRaises(LedgerError): self.reopen(cp,r)

    def test_unresolved_active_alert_blocks_rotation(self):
        cp,w,p=self.ready(); p,_=self.admit(w,p,1,observation('B-USDT'))
        p=w.advance(p,TOKEN,reviewed=True)
        with self.assertRaises(LedgerError): self.turn(w,p)
        self.assertEqual(w.segment_view(p)['active_events'],2)

    def test_wrong_reviewer_and_missing_archive(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        cp,w,p=self.ready(); p,_=self.admit(w,p,1)
        with self.assertRaises(LedgerError):
            rotate(w,p,Ed25519PrivateKey.generate(),admin,reviewed=True)
        self.path().unlink()
        with self.assertRaises(LedgerError): self.turn(w,p)
        self.assertEqual(w.segment_view(p)['active_events'],1)

    def test_append_uses_current_segment_not_original_base(self):
        cp,w,p=self.ready()
        # Exhaust the first segment at two events, then confirm an equally
        # sized second segment remains fully usable at higher global pins.
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',2):
            p,_=self.admit(w,p,11)
            p,_=self.admit(w,p,12)
            r=self.turn(w,p); q=self.reopen(cp,r)
            self.assertEqual(q.segment_view(r)['event_slots_remaining'],2)
            end,_=self.admit(q,r,13)
            self.assertEqual(q.segment_view(end)['event_slots_remaining'],1)
            end,_=self.admit(q,end,14)
            self.assertEqual(q.segment_view(end)['event_slots_remaining'],0)
            self.assertEqual(end.revision,r.revision+2)
            with self.assertRaises(LedgerError): self.admit(q,end,15)
            self.assertEqual(self.reopen(cp,r,end).fifo_view(end),q.fifo_view(end))

if __name__=='__main__': unittest.main(verbosity=2)
