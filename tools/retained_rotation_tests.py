"""Isolated PG retained uncertainty across signed checkpoint rotation."""
import json
import unittest
from unittest.mock import patch
from tools import segment_interruption_tests as baseline
from tools.admission_tests import observation
from tools.dynamic_fifo_tests import TOKEN,P,V
from tools.manual_admission_tests import update
from delta_ledger import LedgerError,canonical,sha
from reviewed_quarantine_ledger import review_body
from retained_rotation_fixture import enable_retained_rotation
from completion_capacity_fixture import budget_view
from segment_history_fixture import audit_history
from segment_interruption_fixture import recovery_view

NEW=baseline.NEW
class RetainedTests(unittest.TestCase):
    setUp=baseline.InterruptionTests.setUp
    tearDown=baseline.InterruptionTests.tearDown
    alert=baseline.InterruptionTests.alert
    export=baseline.InterruptionTests.export
    save=baseline.InterruptionTests.save
    path=baseline.InterruptionTests.path
    checkpoint=baseline.InterruptionTests.checkpoint
    admit=baseline.InterruptionTests.admit
    settled=baseline.InterruptionTests.settled
    segment=baseline.InterruptionTests.segment
    ready=baseline.InterruptionTests.ready
    turn=baseline.InterruptionTests.turn
    reopen=baseline.InterruptionTests.reopen
    guarded=baseline.InterruptionTests.guarded
    controller=baseline.InterruptionTests.controller
    attempt=baseline.InterruptionTests.attempt
    child=baseline.InterruptionTests.child
    stop=staticmethod(baseline.InterruptionTests.stop)
    registered=baseline.InterruptionTests.registered
    recover=baseline.InterruptionTests.recover
    new_attempt=baseline.InterruptionTests.new_attempt
    expose_manual=baseline.InterruptionTests.expose_manual

    def opted(self):
        cp,w,p,old=self.registered()
        p=enable_retained_rotation(w,p,TOKEN,self.reviewer,reviewed=True)
        return cp,w,p,old

    def held(self,opted=True):
        cp,w,p,old=self.opted() if opted else self.registered()
        p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); c.advance(TOKEN,reviewed=True)
        self.attempt(c,'intent',P); self.attempt(c,'expose',P)
        q,at,new=self.recover(w,c.pin,old)
        with patch.object(w,'_now',return_value=at+1):
            for k in ('intent','expose'): q=self.new_attempt(w,q,k,V)
            q=self.new_attempt(w,q,'ack',V,message_id=502)
            q=w.quarantine(q,NEW,reviewed=True)
        return cp,w,q,at,new

    def test_quarantine_survives_rotation_and_unrelated_pair_continues(self):
        cp,w,p,at,new=self.held()
        before=w.fifo_view(p); evidence=recovery_view(w,p)
        r=self.turn(w,p); z=self.reopen(cp,r)
        self.assertEqual(z.fifo_view(r),before)
        self.assertEqual(recovery_view(z,r),evidence)
        with patch.object(z,'_now',return_value=at+2):
            q,_=z.admit(r,NEW,'b'*64,observation('B-USDT'),reviewed=True)
            q=z.advance(q,NEW,reviewed=True)
            self.assertEqual(z.fifo_view(q)['held']['3']['reason'],'pair_quarantined')
            q,_=z.admit(q,NEW,'c'*64,observation('C-USDT'),reviewed=True)
            q=z.advance(q,NEW,reviewed=True)
            for chat,mid in ((P,601),(V,602)):
                for kind in ('intent','expose'): q=self.new_attempt(z,q,kind,chat)
                q=self.new_attempt(z,q,'ack',chat,message_id=mid)
            q=z.settle(q,NEW,reviewed=True)
        result=audit_history(z,q,reviewed=True)
        self.assertEqual(result['rotations'],1)
        self.assertEqual(z.fifo_view(q)['blocked']['b-usdt|1h'],'2')
        self.assertEqual(z.fifo_view(q)['history']['4']['receipts'][V]['message_id'],602)
        self.assertEqual(z.fifo_view(q)['held']['2'],before['held']['2'])
        print('F74_RETAINED_METRICS '+json.dumps(result,sort_keys=True),flush=True)

    def test_legacy_unresolved_rotation_stays_denied(self):
        cp,w,p,at,new=self.held(False)
        with self.assertRaisesRegex(LedgerError,'unresolved operations'):
            self.turn(w,p)
        self.assertEqual(audit_history(w,p,reviewed=True)['rotations'],0)

    def test_active_exposure_still_blocks_rotation(self):
        cp,w,p,old=self.opted()
        p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); c.advance(TOKEN,reviewed=True)
        self.attempt(c,'intent',P); self.attempt(c,'expose',P)
        with self.assertRaisesRegex(LedgerError,'unresolved operations'):
            self.turn(w,c.pin)
        self.assertEqual(audit_history(w,c.pin,reviewed=True)['rotations'],0)

    def test_manual_uncertainty_retained_without_recopy(self):
        cp,w,p,old=self.opted()
        p,_=w.ingest_manual(p,TOKEN,self.signer,[update(2,12)],reviewed=True)
        cmd=w.next_copy(p,TOKEN)[0]; p=w.append(p,cmd); p=self.expose_manual(w,p,cmd)
        q,at,new=self.recover(w,p,old)
        before=w.manual_view(q)
        r=self.turn(w,q); z=self.reopen(cp,r)
        self.assertEqual(z.manual_view(r),before)
        with patch.object(z,'_now',return_value=at+1):
            self.assertIsNone(z.next_copy(r,NEW))
            self.assertIn('uncertain',z.next_confirmation(r,NEW)['payload']['text'])
        self.assertEqual(audit_history(z,r,reviewed=True)['rotations'],1)

    def test_recovery_headroom_protects_exposed_recovery(self):
        cp,w,p,old=self.opted()
        p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); c.advance(TOKEN,reviewed=True)
        self.attempt(c,'intent',P); self.attempt(c,'expose',P)
        p=c.pin; b=budget_view(w,p); used=w.segment_view(p)['active_events']
        self.assertEqual(b['recovery_events'],1)
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',used+b['reserved_events']):
            with self.assertRaisesRegex(LedgerError,'reserved completion capacity'):
                self.admit(w,p,2)
            q,at,new=self.recover(w,p,old)
        self.assertEqual(recovery_view(w,q)['recoveries'][0]['changes'][0]['result'],'uncertain')
        self.assertEqual(budget_view(w,q)['recovery_events'],1)

    def test_signed_opt_in_and_unchanged_policy_after_reopen(self):
        cp,w,p,old=self.registered()
        with self.assertRaises(LedgerError):
            enable_retained_rotation(w,p,TOKEN,self.signer,reviewed=True)
        q=enable_retained_rotation(w,p,TOKEN,self.reviewer,reviewed=True)
        with self.assertRaises(LedgerError):
            enable_retained_rotation(w,q,TOKEN,self.reviewer,reviewed=True)
        r=self.turn(w,q); z=self.reopen(cp,r)
        self.assertEqual(budget_view(z,r)['recovery_events'],1)
        self.assertEqual(audit_history(z,r,reviewed=True)['rotations'],1)

    def test_held_document_exact_json_roundtrip_and_multiple_rotations(self):
        cp,w,p,at,new=self.held()
        before=w.fifo_view(p)
        root=before['held']['2']
        self.assertIs(type(root['attempt']['destinations']),list)
        self.assertEqual(json.loads(canonical(root)),root)
        with w._tx() as cur:
            state,total=w._replay(cur,p)
        from replay_checkpoint import _serialized,_restore,_copy_order
        restored=_restore(json.loads(canonical(_serialized(state))))
        self.assertEqual(restored,state)
        self.assertEqual(_copy_order(restored),_copy_order(state))
        r=self.turn(w,p); z=self.reopen(cp,r)
        with patch.object(z,'_now',return_value=at+2):
            q,_=z.admit(r,NEW,'b'*64,observation('B-USDT'),reviewed=True)
            q=z.advance(q,NEW,reviewed=True)
        r2=self.turn(z,q); v=self.reopen(cp,r2)
        self.assertEqual(v.fifo_view(r2)['held']['2'],root)
        self.assertEqual(v.fifo_view(r2)['held']['3']['reason'],'pair_quarantined')
        self.assertEqual(audit_history(v,r2,reviewed=True)['rotations'],2)

    def test_review_after_rotation_keeps_original_quarantine_evidence(self):
        cp,w,p,at,new=self.held()
        before=w.fifo_view(p)['held']
        rows_sha=sha(canonical(before))
        r=self.turn(w,p); z=self.reopen(cp,r)
        self.assertEqual(sha(canonical(z.fifo_view(r)['held'])),rows_sha)
        root=before['2']
        receipts={d['chat']:dict(operation=d['operation'],
                  message_id=d['attempt']['message_id'] or 777,evidence='e'*64)
                  for d in root['attempt']['destinations']}
        cmd=dict(kind='checkpoint',action='review_quarantine',epoch=2,token=NEW,
                 root_id=2,rows_sha=rows_sha,receipts=receipts)
        cmd['signature']=self.reviewer.sign(review_body(self.scope,r,cmd)).hex()
        with patch.object(z,'_now',return_value=at+2):
            q=z.review(r,cmd,reviewed=True)
        view=z.fifo_view(q)
        self.assertEqual(view['held'],before)
        self.assertEqual(view['blocked'],{})
        self.assertEqual(view['history']['2']['receipts'][P]['message_id'],777)
        self.assertEqual(view['history']['2']['receipts'][V]['message_id'],502)
        self.assertEqual(audit_history(z,q,reviewed=True)['rotations'],1)

if __name__=='__main__': unittest.main(verbosity=2)
