"""PG completion guard: reserve receipts under exact head lock."""
import json
import unittest
from unittest.mock import patch
from tools import rotation_fixture_tests as baseline
from tools.admission_tests import observation
from tools.postgres_tests import admin,client
from tools.dynamic_fifo_tests import TOKEN,P,V
from tools.manual_admission_tests import update
from delta_ledger import LedgerError,sha
from attempt_replay import operation_id
from attempt_postgres_ledger import evidence_body
from completion_capacity_fixture import enable_guard,budget_view,UNIT

class CapacityTests(unittest.TestCase):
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

    def guarded(self):
        cp,w,p=self.ready()
        enable_guard(w,p,admin,reviewed=True)
        return cp,w,p

    def active(self,w,p):
        p,_=self.admit(w,p,1,observation('B-USDT'))
        return w.advance(p,TOKEN,reviewed=True)

    def attempt(self,w,p,kind,chat,**kw):
        with w._tx() as cur: s=w._replay(cur,p)[0]['attempt_state']
        d=next(d for d in s.destinations if d.chat==chat)
        g=d.generation+(kind=='intent')
        cmd=dict(kind='checkpoint',action='attempt',epoch=1,token=TOKEN,
                 event_kind=kind,destination=chat,generation=g,
                 operation=operation_id(s,d,g),payload_sha=d.payload_sha,**kw)
        if kind in ('ack','unknown','confirmed_rejection'):
            cmd['evidence']=sha(b'fixture evidence')
            cmd['signature']=self.signer.sign(evidence_body(self.scope,p,cmd)).hex()
        return w.append(p,cmd)

    def manual(self,w,p,cmd,phase,outcome=None):
        cmd=dict({k:cmd[k] for k in ('kind','action','epoch','token','op')},phase=phase)
        if outcome is not None:
            cmd['outcome']=outcome
            cmd['signature']=self.signer.sign(evidence_body(self.scope,p,cmd)).hex()
        return w.append(p,cmd)

    def test_alert_budget_blocks_activation_without_room(self):
        cp,w,p=self.guarded()
        p,_=self.admit(w,p,1,observation('B-USDT'))
        before=(w.fifo_view(p),w.inspect(p),w.segment_view(p),budget_view(w,p))
        self.assertIsNotNone(before[0]['settled'])
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',31):
            with self.assertRaisesRegex(LedgerError,'reserved completion capacity'):
                w.advance(p,TOKEN,reviewed=True)
        self.assertEqual((w.fifo_view(p),w.inspect(p),w.segment_view(p),budget_view(w,p)),before)

    def test_reserved_alert_capacity_cannot_be_spent_on_admission(self):
        cp,w,p=self.guarded(); p=self.active(w,p)
        b=budget_view(w,p)
        self.assertEqual(b['alert_events'],31)
        used=p.revision-cp[0].revision
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',used+b['reserved_events']):
            with self.assertRaisesRegex(LedgerError,'reserved completion capacity'):
                self.admit(w,p,2)
        self.assertEqual(len(w.fifo_view(p)['queue']['items']),1)
        print('F73_COMPLETION_METRICS '+json.dumps(b,sort_keys=True),flush=True)

    def test_alert_cancel_and_two_ack_settlement(self):
        cp,w,p=self.guarded(); p=self.active(w,p)
        # Two extra slots cover an intent/cancel pair without sacrificing
        # the remaining bounded initial attempts and optional edits.
        limit=p.revision-cp[0].revision+31+2
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',limit):
            p=self.attempt(w,p,'intent',P)
            p=self.attempt(w,p,'cancel_before_exposure',P)
            with self.assertRaisesRegex(LedgerError,'reserved completion capacity'):
                self.attempt(w,p,'intent',P)
        # With adequate slack, normal terminal receipt writes remain valid.
        for chat,mid in ((P,501),(V,502)):
            p=self.attempt(w,p,'intent',chat)
            p=self.attempt(w,p,'expose',chat)
            p=self.attempt(w,p,'ack',chat,message_id=mid)
        self.assertEqual(budget_view(w,p)['alert_events'],7)
        p=w.settle(p,TOKEN,reviewed=True)
        self.assertEqual(budget_view(w,p)['reserved_events'],0)
        self.assertEqual(w.fifo_view(p)['history']['2']['receipts'][P]['message_id'],501)

    def test_manual_copy_and_confirmation_reserve_survives_reopen(self):
        cp,w,p=self.guarded()
        p,_=w.ingest_manual(p,TOKEN,self.signer,[update(2,12)],reviewed=True)
        cmd=w.next_copy(p,TOKEN)[0]
        p=w.append(p,cmd)
        self.assertEqual(budget_view(w,p)['manual_events'],5)
        w=self.segment(cp)
        used=p.revision-cp[0].revision
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',used+5):
            with self.assertRaisesRegex(LedgerError,'reserved completion capacity'):
                self.admit(w,p,1)
            p=self.manual(w,p,cmd,'expose')
            p=self.manual(w,p,cmd,'ack',dict(kind='ack',receipts=[601]))
            self.assertEqual(budget_view(w,p)['manual_events'],3)
            conf=w.next_confirmation(p,TOKEN)
            p=w.append(p,conf)
            p=self.manual(w,p,conf,'expose')
            p=self.manual(w,p,conf,'ack',dict(kind='ack',message_id=701))
            self.assertEqual(budget_view(w,p)['reserved_events'],0)
            self.assertEqual(w.segment_view(p)['event_slots_remaining'],0)

    def test_byte_reserve_and_no_mutation(self):
        cp,w,p=self.guarded()
        p,_=self.admit(w,p,1,observation('B-USDT'))
        before=(w.fifo_view(p),w.inspect(p),w.segment_view(p),budget_view(w,p))
        used=before[2]['active_ciphertext_bytes']
        self.assertIsNotNone(before[0]['settled'])
        with patch('segmented_fixture_ledger.SEGMENT_BYTES',used+31*UNIT):
            with self.assertRaisesRegex(LedgerError,'reserved completion capacity'):
                w.advance(p,TOKEN,reviewed=True)
        self.assertEqual((w.fifo_view(p),w.inspect(p),w.segment_view(p),budget_view(w,p)),before)

    def test_guard_persists_across_rotation_and_adapter_cannot_remove(self):
        cp,w,p=self.guarded(); p,_=self.admit(w,p,1)
        r=self.turn(w,p); q=self.reopen(cp,r)
        self.assertTrue(budget_view(q,r)['enabled'])
        import psycopg2
        db=client()
        try:
            with db.cursor() as cur:
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    cur.execute('DELETE FROM f73_fixture.completion_guard WHERE scope=%s',(self.scope,))
        finally: db.rollback(); db.close()
        self.assertTrue(budget_view(q,r)['enabled'])

    def test_overlapping_manual_and_alert_add_obligations(self):
        cp,w,p=self.guarded(); p=self.active(w,p)
        p,_=w.ingest_manual(p,TOKEN,self.signer,[update(2,12)],reviewed=True)
        cmd=w.next_copy(p,TOKEN)[0]
        p=w.append(p,cmd)
        b=budget_view(w,p)
        self.assertEqual(b['alert_events'],31)
        self.assertEqual(b['manual_events'],5)
        self.assertEqual(b['reserved_events'],36)

    def test_two_destination_receipts_with_tight_reserved_capacity(self):
        cp,w,p=self.guarded(); p=self.active(w,p)
        before=budget_view(w,p)
        used=p.revision-cp[0].revision
        # Initial bound includes all four attempts per destination and
        # optional edits; allow two additional slots for intent/cancel slack.
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',used+before['reserved_events']+2):
            for chat,mid in ((P,501),(V,502)):
                p=self.attempt(w,p,'intent',chat)
                p=self.attempt(w,p,'expose',chat)
                p=self.attempt(w,p,'ack',chat,message_id=mid)
            self.assertTrue(w.inspect(p)['initial_acks_complete'])
            p=w.settle(p,TOKEN,reviewed=True)
            self.assertEqual(budget_view(w,p)['reserved_events'],0)
            receipts=w.fifo_view(p)['history']['2']['receipts']
            self.assertEqual(receipts[P]['message_id'],501)
            self.assertEqual(receipts[V]['message_id'],502)
        q=self.segment(cp)
        self.assertEqual(q.fifo_view(p),w.fifo_view(p))
        self.assertTrue(budget_view(q,p)['enabled'])

if __name__=='__main__': unittest.main(verbosity=2)
