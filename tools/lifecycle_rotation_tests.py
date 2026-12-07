"""Isolated PG lifecycle preflight and exact completion evidence."""
import json
import unittest
from unittest.mock import patch
from tools import completion_capacity_tests as baseline
from tools.admission_tests import observation
from tools.postgres_tests import admin
from tools.dynamic_fifo_tests import TOKEN,P,V
from tools.manual_admission_tests import update
from delta_ledger import LedgerError,sha,canonical
from attempt_replay import operation_id
from attempt_postgres_ledger import evidence_body
from completion_capacity_fixture import budget_view,UNIT
from lifecycle_rotation_fixture import LifecycleRotationController
from segment_history_fixture import audit_history

class LifecycleTests(unittest.TestCase):
    setUp=baseline.CapacityTests.setUp
    tearDown=baseline.CapacityTests.tearDown
    alert=baseline.CapacityTests.alert
    export=baseline.CapacityTests.export
    save=baseline.CapacityTests.save
    path=baseline.CapacityTests.path
    checkpoint=baseline.CapacityTests.checkpoint
    admit=baseline.CapacityTests.admit
    settled=baseline.CapacityTests.settled
    segment=baseline.CapacityTests.segment
    ready=baseline.CapacityTests.ready
    turn=baseline.CapacityTests.turn
    reopen=baseline.CapacityTests.reopen
    guarded=baseline.CapacityTests.guarded

    def controller(self,cp,w,p):
        return LifecycleRotationController(w,p,self.reviewer,admin,
                   lambda r:self.reopen(cp,r),reviewed=True)

    def attempt(self,c,kind,chat,**kw):
        with c.w._tx() as cur: s=c.w._replay(cur,c.pin)[0]['attempt_state']
        d=next(d for d in s.destinations if d.chat==chat)
        g=d.generation+(kind=='intent')
        cmd=dict(kind='checkpoint',action='attempt',epoch=1,token=TOKEN,
                 event_kind=kind,destination=chat,generation=g,
                 operation=operation_id(s,d,g),payload_sha=d.payload_sha,**kw)
        if kind in ('ack','unknown','confirmed_rejection'):
            cmd['evidence']=sha(b'fixture')
            cmd['signature']=self.signer.sign(evidence_body(self.scope,c.pin,cmd)).hex()
        return c.append(c.pin,cmd,reviewed=True)

    def manual(self,c,cmd,phase,outcome=None):
        cmd=dict({k:cmd[k] for k in ('kind','action','epoch','token','op')},phase=phase)
        if outcome is not None:
            cmd['outcome']=outcome
            cmd['signature']=self.signer.sign(evidence_body(self.scope,c.pin,cmd)).hex()
        return c.append(c.pin,cmd,reviewed=True)

    def test_rotates_before_alert_and_completes_both_receipts(self):
        cp,w,p=self.guarded(); p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p)
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',35):
            c.advance(TOKEN,reviewed=True)
            self.assertEqual(c.pin.revision,p.revision+2)
            self.assertEqual(c.w.segment_view(c.pin)['active_events'],1)
            self.assertEqual(budget_view(c.w,c.pin)['alert_events'],32)
            for chat,mid in ((P,501),(V,502)):
                for kind in ('intent','expose'): self.attempt(c,kind,chat)
                self.attempt(c,'ack',chat,message_id=mid)
            head=c.w.fifo_view(c.pin)['bound_head']
            c.append(c.pin,dict(kind='checkpoint',action='settle_fifo',epoch=1,token=TOKEN,
                      entry_id=head['entry_id'],head_sha=head['head_sha']),reviewed=True)
            result=audit_history(c.w,c.pin,reviewed=True)
            self.assertEqual(result['rotations'],1)
            self.assertEqual(budget_view(c.w,c.pin)['reserved_events'],0)
            self.assertEqual(c.w.fifo_view(c.pin)['history']['2']['receipts'][V]['message_id'],502)
            print('F73_LIFECYCLE_METRICS '+json.dumps(result,sort_keys=True),flush=True)

    def test_manual_intent_rotates_and_confirmation_fits(self):
        cp,w,p=self.guarded()
        p,_=w.ingest_manual(p,TOKEN,self.signer,[update(2,12)],reviewed=True)
        c=self.controller(cp,w,p)
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',6):
            _,cmd=c.start_manual(TOKEN,reviewed=True)
            self.assertEqual(c.pin.revision,p.revision+2)
            self.manual(c,cmd,'expose')
            self.manual(c,cmd,'ack',dict(kind='ack',receipts=[601]))
            _,conf=c.start_manual(TOKEN,confirmation=True,reviewed=True)
            self.manual(c,conf,'expose')
            self.manual(c,conf,'ack',dict(kind='ack',message_id=701))
            self.assertEqual(c.w.segment_view(c.pin)['event_slots_remaining'],0)
            self.assertEqual(budget_view(c.w,c.pin)['reserved_events'],0)
            self.assertEqual(audit_history(c.w,c.pin,reviewed=True)['rotations'],1)

    def test_no_rotation_during_active_alert(self):
        cp,w,p=self.guarded(); p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); c.advance(TOKEN,reviewed=True)
        self.attempt(c,'intent',P); self.attempt(c,'expose',P)
        old=c.pin
        used=c.w.segment_view(old)['active_events']
        reserve=budget_view(c.w,old)['reserved_events']
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',used+reserve):
            with self.assertRaisesRegex(LedgerError,'unresolved operations'):
                c.admit(TOKEN,'b'*64,observation('C-USDT'),reviewed=True)
        self.assertTrue(c.stopped)
        self.assertEqual(c.pin,old)
        self.assertEqual(audit_history(c.w,old,reviewed=True)['rotations'],0)

    def test_empty_segment_insufficient_no_mutation(self):
        cp,w,p=self.guarded(); p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p)
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',34):
            with self.assertRaisesRegex(LedgerError,'cannot fit'):
                c.advance(TOKEN,reviewed=True)
        self.assertEqual(c.pin,p)
        self.assertEqual(audit_history(w,p,reviewed=True)['rotations'],0)

    def test_byte_preflight_rotates_even_when_event_slots_available(self):
        cp,w,p=self.guarded(); p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p)
        with patch('segmented_fixture_ledger.SEGMENT_BYTES',35*UNIT):
            c.advance(TOKEN,reviewed=True)
        self.assertEqual(audit_history(c.w,c.pin,reviewed=True)['rotations'],1)

    def test_lost_rotation_reply_stops_before_activation(self):
        cp,w,p=self.guarded(); p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); pins=[]
        def lost(stage,pin):
            if stage=='after_commit':
                pins.append(pin); raise OSError('lost fixture rotation reply')
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',35):
            with self.assertRaises(OSError): c.advance(TOKEN,reviewed=True,_rotation_fault=lost)
            with self.assertRaises(LedgerError): c.advance(TOKEN,reviewed=True)
        q=self.reopen(cp,pins[0])
        self.assertIsNotNone(q.fifo_view(pins[0])['settled'])
        self.assertEqual(q.segment_view(pins[0])['active_events'],0)

    def test_refuses_unguarded_scope_and_stale_completion(self):
        cp,w,p=self.ready()
        with self.assertRaisesRegex(LedgerError,'guard required'): self.controller(cp,w,p)
        from completion_capacity_fixture import enable_guard
        enable_guard(w,p,admin,reviewed=True)
        c=self.controller(cp,w,p)
        sid=format(9001,'064x')
        snap=observation('B-USDT')
        self.assertNotIn(sid,w.fifo_view(p)['submissions'])
        q,e=c.admit(TOKEN,sid,snap,reviewed=True)
        self.assertEqual(e,2)
        self.assertGreater(q.revision,p.revision)
        before=w.fifo_view(q)
        with self.assertRaisesRegex(LedgerError,'exact current'):
            c.append(p,dict(kind='checkpoint',action='settle_fifo'),reviewed=True)
        self.assertTrue(c.stopped)
        self.assertEqual(w.fifo_view(q),before)

    def test_historical_submission_collision_never_mutates_or_rotates(self):
        cp,w,p=self.guarded()
        c=self.controller(cp,w,p)
        sid='a'*64
        before=w.fifo_view(p)
        self.assertIn(sid,before['submissions'])
        with self.assertRaisesRegex(LedgerError,'submission ID payload mismatch'):
            c.admit(TOKEN,sid,observation('B-USDT'),reviewed=True)
        self.assertTrue(c.stopped)
        self.assertEqual(c.pin,p)
        self.assertEqual(w.fifo_view(p),before)
        self.assertEqual(audit_history(w,p,reviewed=True)['rotations'],0)

    def test_signed_receipt_cannot_be_rebound_to_new_pin(self):
        cp,w,p=self.guarded()
        p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p)
        c.advance(TOKEN,reviewed=True)
        self.attempt(c,'intent',P)
        self.attempt(c,'expose',P)
        old_pin=c.pin
        with c.w._tx() as cur:
            state=c.w._replay(cur,old_pin)[0]['attempt_state']
        d=next(x for x in state.destinations if x.chat==P)
        cmd=dict(kind='checkpoint',action='attempt',epoch=1,token=TOKEN,
                 event_kind='ack',destination=P,generation=d.generation,
                 operation=operation_id(state,d,d.generation),payload_sha=d.payload_sha,
                 message_id=501,evidence=sha(b'fixture'))
        cmd['signature']=self.signer.sign(evidence_body(self.scope,old_pin,cmd)).hex()
        self.attempt(c,'intent',V)
        current=c.pin
        before=c.w.inspect(current)
        with self.assertRaises(LedgerError):
            c.append(current,cmd,reviewed=True)
        self.assertTrue(c.stopped)
        self.assertEqual(c.pin,current)
        self.assertEqual(c.w.inspect(current),before)
        self.assertEqual(next(x for x in before['destinations'] if x['chat']==P)['attempt']['phase'],'exposed')
        self.assertEqual(audit_history(c.w,current,reviewed=True)['rotations'],0)

if __name__=='__main__': unittest.main(verbosity=2)
