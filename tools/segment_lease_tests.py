"""Real PostgreSQL synthetic same-owner renewal, with simulated DB clock."""
import json
import unittest
from unittest.mock import patch
from tools import lifecycle_rotation_tests as baseline
from tools.admission_tests import observation
from tools.dynamic_fifo_tests import TOKEN,P,V
from tools.manual_admission_tests import update
from delta_ledger import LedgerError,MAX_TTL_MS
from completion_capacity_fixture import budget_view
from segment_history_fixture import audit_history

class LeaseTests(unittest.TestCase):
    setUp=baseline.LifecycleTests.setUp
    tearDown=baseline.LifecycleTests.tearDown
    alert=baseline.LifecycleTests.alert
    export=baseline.LifecycleTests.export
    save=baseline.LifecycleTests.save
    path=baseline.LifecycleTests.path
    checkpoint=baseline.LifecycleTests.checkpoint
    admit=baseline.LifecycleTests.admit
    settled=baseline.LifecycleTests.settled
    segment=baseline.LifecycleTests.segment
    ready=baseline.LifecycleTests.ready
    turn=baseline.LifecycleTests.turn
    reopen=baseline.LifecycleTests.reopen
    guarded=baseline.LifecycleTests.guarded
    controller=baseline.LifecycleTests.controller
    attempt=baseline.LifecycleTests.attempt
    manual=baseline.LifecycleTests.manual

    def test_extend_and_reopen_preserves_history(self):
        cp,w,p=self.guarded()
        before=w.inspect(p); fifo=w.fifo_view(p); manual=w.manual_view(p)
        at=before['expiry']-1000
        with patch.object(w,'_now',return_value=at):
            q=w.renew(p,TOKEN,60000,reviewed=True)
        r=self.segment(cp)
        after=r.inspect(q)
        self.assertEqual(after['epoch'],before['epoch'])
        self.assertEqual(after['expiry'],at+60000)
        self.assertEqual(after['destinations'],before['destinations'])
        self.assertEqual(r.fifo_view(q),fifo)
        self.assertEqual(r.manual_view(q),manual)
        self.assertEqual(audit_history(r,q,reviewed=True)['active_events'],1)
        print('F74_RENEWAL_METRICS '+json.dumps(dict(extension_ms=after['expiry']-before['expiry'],
                  same_epoch=after['epoch']==before['epoch'],global_revision=q.revision,
                  authorized_to_send=False),sort_keys=True),flush=True)

    def test_active_pending_alert_can_complete_after_original_expiry(self):
        cp,w,p=self.guarded(); p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); c.advance(TOKEN,reviewed=True)
        old=c.w.inspect(c.pin); at=old['expiry']-1000
        with patch.object(c.w,'_now',return_value=at):
            c.renew(TOKEN,60000,reviewed=True)
        with patch.object(c.w,'_now',return_value=old['expiry']+1):
            for chat,mid in ((P,501),(V,502)):
                self.attempt(c,'intent',chat); self.attempt(c,'expose',chat)
                self.attempt(c,'ack',chat,message_id=mid)
            head=c.w.fifo_view(c.pin)['bound_head']
            c.append(c.pin,dict(kind='checkpoint',action='settle_fifo',epoch=1,token=TOKEN,
                       entry_id=head['entry_id'],head_sha=head['head_sha']),reviewed=True)
        self.assertEqual(c.w.fifo_view(c.pin)['history']['2']['receipts'][P]['message_id'],501)
        self.assertEqual(budget_view(c.w,c.pin)['reserved_events'],0)
        self.assertFalse(c.w.inspect(c.pin)['authorized_to_send'])

    def test_wrong_token_expiry_clock_and_ttl_rejected(self):
        cp,w,p=self.guarded(); before=w.inspect(p)
        for at,token,ttl in ((before['expiry'],'a'*64,60000),
                (before['clock']-1,TOKEN,60000),
                (before['expiry']-1,'f'*64,60000),
                (before['expiry']-1,TOKEN,MAX_TTL_MS+1),
                (before['clock'],TOKEN,1000)):
            with patch.object(w,'_now',return_value=at):
                with self.assertRaises(LedgerError): w.renew(p,token,ttl,reviewed=True)
        self.assertEqual(w.inspect(p),before)

    def test_expiry_between_write_and_commit_rolls_back(self):
        cp,w,p=self.guarded(); before=w.inspect(p)
        with patch.object(w,'_now',side_effect=[before['expiry']-1,before['expiry']]):
            with self.assertRaisesRegex(LedgerError,'lease changed'):
                w.renew(p,TOKEN,60000,reviewed=True)
        self.assertEqual(w.inspect(p),before)
        self.assertEqual(w.segment_view(p)['active_events'],0)

    def test_exposed_alert_and_manual_intent_block_renewal(self):
        cp,w,p=self.guarded(); p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); c.advance(TOKEN,reviewed=True)
        self.attempt(c,'intent',P); self.attempt(c,'expose',P)
        p=c.pin; before=w.inspect(p)
        with patch.object(w,'_now',return_value=before['expiry']-1):
            with self.assertRaisesRegex(LedgerError,'alert evidence'):
                w.renew(p,TOKEN,60000,reviewed=True)
        self.assertEqual(w.inspect(p),before)
        self.attempt(c,'ack',P,message_id=501)
        p,_=w.ingest_manual(c.pin,TOKEN,self.signer,[update(2,12)],reviewed=True)
        cmd=w.next_copy(p,TOKEN)[0]
        p=w.append(p,cmd)
        before=w.inspect(p)
        with patch.object(w,'_now',return_value=before['expiry']-1):
            with self.assertRaisesRegex(LedgerError,'manual evidence'):
                w.renew(p,TOKEN,60000,reviewed=True)
        self.assertEqual(w.inspect(p),before)

    def test_reserved_completion_slots_cannot_be_consumed(self):
        cp,w,p=self.guarded(); p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); c.advance(TOKEN,reviewed=True)
        p=c.pin; before=w.inspect(p)
        used=w.segment_view(p)['active_events']; budget=budget_view(w,p)
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',used+budget['reserved_events']):
            with patch.object(w,'_now',return_value=before['expiry']-1):
                with self.assertRaisesRegex(LedgerError,'reserved completion capacity'):
                    w.renew(p,TOKEN,60000,reviewed=True)
        self.assertEqual(w.inspect(p),before)

    def test_idle_rotation_then_renewal_and_stale_pin(self):
        cp,w,p=self.guarded(); p,_=self.admit(w,p,1)
        c=self.controller(cp,w,p)
        before=w.inspect(p)
        # Both original and reopened adapters use the same provider clock.
        at=before['expiry']-1000
        with patch('segmented_fixture_ledger.SegmentedFixtureLedger._now',return_value=at):
            with patch('segmented_fixture_ledger.SEGMENT_EVENTS',1):
                q=c.renew(TOKEN,60000,reviewed=True)
                self.assertEqual(q.revision,p.revision+2)
                self.assertEqual(c.w.inspect(q)['expiry'],at+60000)
                self.assertEqual(audit_history(c.w,q,reviewed=True)['rotations'],1)
                with self.assertRaises(LedgerError): w.renew(p,TOKEN,60000,reviewed=True)

    def test_lost_renewal_reply_stops_controller(self):
        cp,w,p=self.guarded(); c=self.controller(cp,w,p); pins=[]
        at=w.inspect(p)['expiry']-1000
        def lost(stage,pin):
            if stage=='after_commit':
                pins.append(pin); raise OSError('lost renewal response')
        with patch.object(w,'_now',return_value=at):
            with self.assertRaises(OSError): c.renew(TOKEN,60000,reviewed=True,_fault=lost)
            with self.assertRaises(LedgerError): c.renew(TOKEN,60000,reviewed=True)
        self.assertTrue(c.stopped)
        self.assertEqual(c.pin,p)
        self.assertEqual(self.segment(cp).inspect(pins[0])['expiry'],at+60000)

if __name__=='__main__': unittest.main(verbosity=2)
