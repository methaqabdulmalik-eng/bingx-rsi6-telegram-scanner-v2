"""Isolated real PG and actual same-host disposable child termination."""
import json
import subprocess
import sys
import unittest
from unittest.mock import patch
from tools import segment_lease_tests as baseline
from tools.admission_tests import observation
from tools.dynamic_fifo_tests import TOKEN,P,V
from delta_ledger import LedgerError
from segment_owner_fixture import SegmentSupervisor,owner_view
from segment_history_fixture import audit_history
from lease_boundary_fixture import enable_policy

NEW='e'*64

class OwnerTests(unittest.TestCase):
    setUp=baseline.LeaseTests.setUp
    tearDown=baseline.LeaseTests.tearDown
    alert=baseline.LeaseTests.alert
    export=baseline.LeaseTests.export
    save=baseline.LeaseTests.save
    path=baseline.LeaseTests.path
    checkpoint=baseline.LeaseTests.checkpoint
    admit=baseline.LeaseTests.admit
    settled=baseline.LeaseTests.settled
    segment=baseline.LeaseTests.segment
    ready=baseline.LeaseTests.ready
    turn=baseline.LeaseTests.turn
    reopen=baseline.LeaseTests.reopen
    guarded=baseline.LeaseTests.guarded
    controller=baseline.LeaseTests.controller
    attempt=baseline.LeaseTests.attempt

    def child(self):
        p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])
        self.addCleanup(self.stop,p)
        return SegmentSupervisor(p,self.scope,self.reviewer,synthetic_only=True)

    @staticmethod
    def stop(p):
        if p.poll() is None:
            p.terminate()
            try: p.wait(timeout=3)
            except subprocess.TimeoutExpired: p.kill(); p.wait(timeout=3)

    def registered(self):
        cp,w,p=self.guarded()
        old=self.child()
        p=old.register(w,p,TOKEN,reviewed=True)
        return cp,w,p,old

    def test_expired_terminated_owner_replaced_preserves_queue_and_receipts(self):
        cp,w,p,old=self.registered()
        p,_=self.admit(w,p,1,observation('B-USDT',50))
        before=w.fifo_view(p); man=w.manual_view(p)
        expiry=w.inspect(p)['expiry']; new=self.child()
        self.stop(old.process)
        with patch.object(w,'_now',return_value=expiry+1):
            q=old.replace_owner(w,p,new,NEW,120000,reviewed=True)
            self.assertEqual(owner_view(w,q)['epoch'],2)
            self.assertEqual(w.fifo_view(q),before)
            self.assertEqual(w.manual_view(q),man)
            with self.assertRaises(LedgerError):
                w.admit(q,TOKEN,'b'*64,observation('C-USDT',50),reviewed=True)
            r,e=w.admit(q,NEW,'b'*64,observation('C-USDT',50),reviewed=True)
        self.assertEqual(e,3)
        reopened=self.segment(cp)
        self.assertEqual(reopened.fifo_view(r),w.fifo_view(r))
        self.assertEqual(owner_view(reopened,r)['registered_owners'],2)
        self.assertEqual(audit_history(reopened,r,reviewed=True)['active_events'],4)
        print('F74_OWNER_METRICS '+json.dumps(dict(old_epoch=1,new_epoch=2,
              registered_owners=2,old_token_rejected=True,global_revision=r.revision,
              authorized_to_send=False),sort_keys=True),flush=True)

    def test_live_or_unexpired_owner_cannot_be_replaced(self):
        cp,w,p,old=self.registered(); new=self.child()
        expiry=w.inspect(p)['expiry']
        with patch.object(w,'_now',return_value=expiry+1):
            with self.assertRaisesRegex(LedgerError,'terminated'):
                old.replace_owner(w,p,new,NEW,120000,reviewed=True)
        self.stop(old.process)
        with patch.object(w,'_now',return_value=expiry-1):
            with self.assertRaisesRegex(LedgerError,'expired registered'):
                old.replace_owner(w,p,new,NEW,120000,reviewed=True)
        self.assertEqual(owner_view(w,p)['epoch'],1)

    def test_wrong_registered_runner_and_reused_token_rejected(self):
        cp,w,p,old=self.registered(); other=self.child(); new=self.child()
        self.stop(other.process); self.stop(old.process)
        expiry=w.inspect(p)['expiry']
        with patch.object(w,'_now',return_value=expiry):
            with self.assertRaises(LedgerError):
                other.replace_owner(w,p,new,NEW,120000,reviewed=True)
            with self.assertRaises(LedgerError):
                old.replace_owner(w,p,new,TOKEN,120000,reviewed=True)
        self.assertEqual(owner_view(w,p)['runner_id'],old.runner_id)

    def test_unresolved_alert_blocks_replacement(self):
        cp,w,p,old=self.registered()
        p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); c.advance(TOKEN,reviewed=True)
        self.attempt(c,'intent',P); self.attempt(c,'expose',P)
        p=c.pin; expiry=w.inspect(p)['expiry']; new=self.child(); self.stop(old.process)
        before=w.inspect(p)
        with patch.object(w,'_now',return_value=expiry+1):
            with self.assertRaisesRegex(LedgerError,'unresolved operations'):
                old.replace_owner(w,p,new,NEW,120000,reviewed=True)
        self.assertEqual(w.inspect(p),before)

    def test_stale_pin_and_duplicate_registration_rejected(self):
        cp,w,p,old=self.registered(); new=self.child()
        with self.assertRaisesRegex(LedgerError,'already registered'):
            new.register(w,p,TOKEN,reviewed=True)
        q,_=self.admit(w,p,1)
        expiry=w.inspect(q)['expiry']; self.stop(old.process)
        with patch.object(w,'_now',return_value=expiry):
            with self.assertRaises(LedgerError):
                old.replace_owner(w,p,new,NEW,120000,reviewed=True)
            r=old.replace_owner(w,q,new,NEW,120000,reviewed=True)
        self.assertEqual(owner_view(w,r)['runner_id'],new.runner_id)

    def test_commit_clock_rollback_and_lost_reply(self):
        cp,w,p,old=self.registered(); new=self.child(); self.stop(old.process)
        expiry=w.inspect(p)['expiry']
        with patch.object(w,'_now',side_effect=[expiry,expiry+120000]):
            with self.assertRaisesRegex(LedgerError,'replacement lease changed'):
                old.replace_owner(w,p,new,NEW,120000,reviewed=True)
        self.assertEqual(owner_view(w,p)['epoch'],1)
        pins=[]
        def lost(stage,pin):
            if stage=='after_commit':
                pins.append(pin); raise OSError('lost replacement reply')
        with patch.object(w,'_now',return_value=expiry):
            with self.assertRaises(OSError):
                old.replace_owner(w,p,new,NEW,120000,reviewed=True,_fault=lost)
            with self.assertRaises(LedgerError):
                old.replace_owner(w,p,new,NEW,120000,reviewed=True)
        self.assertEqual(owner_view(self.segment(cp),pins[0])['epoch'],2)

    def test_replacement_and_renewal_after_rotation(self):
        cp,w,p,old=self.registered(); new=self.child(); self.stop(old.process)
        expiry=w.inspect(p)['expiry']
        with patch.object(w,'_now',return_value=expiry):
            q=old.replace_owner(w,p,new,NEW,120000,reviewed=True)
        r=self.turn(w,q); z=self.reopen(cp,r)
        with patch.object(z,'_now',return_value=expiry+100000):
            end=z.renew(r,NEW,120000,reviewed=True)
        self.assertEqual(owner_view(z,end)['epoch'],2)
        self.assertEqual(owner_view(z,end)['runner_id'],new.runner_id)
        self.assertEqual(audit_history(z,end,reviewed=True)['rotations'],1)

if __name__=='__main__': unittest.main(verbosity=2)
