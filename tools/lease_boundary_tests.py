"""Real PostgreSQL proactive renewal and lease margins, simulated clock."""
import json
import unittest
from unittest.mock import patch
from tools import segment_lease_tests as baseline
from tools.admission_tests import observation
from tools.dynamic_fifo_tests import TOKEN,P
from tools.postgres_tests import admin,client
from tools.manual_admission_tests import update
from delta_ledger import LedgerError
from lease_boundary_fixture import enable_policy,LeaseDeferred
from segment_history_fixture import audit_history

class BoundaryTests(unittest.TestCase):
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
    manual=baseline.LeaseTests.manual

    def configured(self):
        cp,w,p=self.guarded()
        enable_policy(w,p,admin,reviewed=True)
        return cp,w,p

    def test_idle_tick_renews_only_when_due(self):
        cp,w,p=self.configured(); c=self.controller(cp,w,p)
        old=w.inspect(p); expiry=old['expiry']
        with patch.object(w,'_now',return_value=expiry-30000):
            self.assertEqual(c.tick(TOKEN,reviewed=True),(p,'not_due'))
        at=expiry-20000
        with patch.object(w,'_now',return_value=at):
            q,status=c.tick(TOKEN,reviewed=True)
            self.assertEqual(status,'renewed')
            self.assertEqual(c.tick(TOKEN,reviewed=True),(q,'not_due'))
        self.assertEqual(w.inspect(q)['expiry'],at+120000)
        self.assertEqual(q.revision,p.revision+1)
        self.assertEqual(audit_history(w,q,reviewed=True)['active_events'],1)
        print('F74_BOUNDARY_METRICS '+json.dumps(dict(extension_ms=100000,
                   renewal_events=1,global_revision=q.revision,authorized_to_send=False)),flush=True)

    def test_automatic_renewal_before_alert_activation(self):
        cp,w,p=self.configured(); p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); expiry=w.inspect(p)['expiry']
        with patch.object(w,'_now',return_value=expiry-1000):
            with self.assertRaises(LeaseDeferred): w.advance(p,TOKEN,reviewed=True)
            q=c.advance(TOKEN,reviewed=True)
        self.assertEqual(q.revision,p.revision+2)
        self.assertEqual(w.inspect(q)['expiry'],expiry+119000)
        with patch.object(w,'_now',return_value=expiry+1):
            self.attempt(c,'intent',P)
            self.attempt(c,'expose',P)
            self.attempt(c,'ack',P,message_id=501)
        self.assertEqual(next(d for d in w.inspect(c.pin)['destinations'] if d['chat']==P)['attempt']['message_id'],501)

    def test_tick_defers_during_exposure_keeps_receipt_pin(self):
        cp,w,p=self.configured(); p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); expiry=w.inspect(p)['expiry']
        with patch.object(w,'_now',return_value=expiry-30000):
            c.advance(TOKEN,reviewed=True)
            self.attempt(c,'intent',P)
            self.attempt(c,'expose',P)
        exposed=c.pin
        with patch.object(w,'_now',return_value=expiry-1000):
            self.assertEqual(c.tick(TOKEN,reviewed=True),(exposed,'deferred'))
            self.assertFalse(c.stopped)
            self.attempt(c,'ack',P,message_id=501)
            q,status=c.tick(TOKEN,reviewed=True)
        self.assertEqual(status,'renewed')
        self.assertEqual(q.revision,exposed.revision+2)

    def test_margin_rechecked_before_commit_and_cancel_still_possible(self):
        cp,w,p=self.configured(); p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); expiry=w.inspect(p)['expiry']
        with patch.object(w,'_now',return_value=expiry-30000):
            c.advance(TOKEN,reviewed=True)
            self.attempt(c,'intent',P)
        old=c.pin; before=w.inspect(old)
        with patch.object(w,'_now',side_effect=[expiry-6000,expiry-4000]):
            with self.assertRaises(LeaseDeferred): self.attempt(c,'expose',P)
        self.assertEqual(c.pin,old)
        self.assertEqual(w.inspect(old),before)
        self.assertFalse(c.stopped)
        with patch.object(w,'_now',return_value=expiry-4000):
            self.attempt(c,'cancel_before_exposure',P)
            q,status=c.tick(TOKEN,reviewed=True)
        self.assertEqual(status,'renewed')

    def test_manual_intent_auto_renews_and_ack_retained(self):
        cp,w,p=self.configured()
        p,_=w.ingest_manual(p,TOKEN,self.signer,[update(2,12)],reviewed=True)
        c=self.controller(cp,w,p); expiry=w.inspect(p)['expiry']
        with patch.object(w,'_now',return_value=expiry-1000):
            q,cmd=c.start_manual(TOKEN,reviewed=True)
        self.assertEqual(q.revision,p.revision+2)
        with patch.object(w,'_now',return_value=expiry+1):
            self.manual(c,cmd,'expose')
            self.manual(c,cmd,'ack',dict(kind='ack',receipts=[601]))
        self.assertEqual(w.manual_view(c.pin)['state']['manual']['records']['12']['destination_id'],601)

    def test_expired_tick_never_resurrects(self):
        cp,w,p=self.configured(); c=self.controller(cp,w,p); old=w.inspect(p)
        with patch.object(w,'_now',return_value=old['expiry']):
            with self.assertRaises(LedgerError): c.tick(TOKEN,reviewed=True)
        self.assertTrue(c.stopped)
        self.assertEqual(w.inspect(p),old)

    def test_lost_tick_reply_stops_no_automatic_retry(self):
        cp,w,p=self.configured(); c=self.controller(cp,w,p); pins=[]
        expiry=w.inspect(p)['expiry']
        def lost(stage,pin):
            if stage=='after_commit': pins.append(pin); raise OSError('lost renewal')
        with patch.object(w,'_now',return_value=expiry-1000):
            with self.assertRaises(OSError): c.tick(TOKEN,reviewed=True,_fault=lost)
            with self.assertRaises(LedgerError): c.tick(TOKEN,reviewed=True)
        self.assertTrue(c.stopped)
        self.assertEqual(c.pin,p)
        self.assertEqual(self.segment(cp).inspect(pins[0])['expiry'],expiry+119000)

    def test_policy_persists_after_rotation_and_adapter_cannot_remove(self):
        cp,w,p=self.configured(); p,_=self.admit(w,p,1)
        r=self.turn(w,p); q=self.reopen(cp,r); c=self.controller(cp,q,r)
        import psycopg2
        db=client()
        try:
            with db.cursor() as cur:
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    cur.execute('DELETE FROM f73_fixture.lease_policy WHERE scope=%s',(self.scope,))
        finally: db.rollback(); db.close()
        expiry=q.inspect(r)['expiry']
        with patch.object(q,'_now',return_value=expiry-1000):
            end,status=c.tick(TOKEN,reviewed=True)
        self.assertEqual(status,'renewed')
        self.assertEqual(q.inspect(end)['expiry'],expiry+119000)
        self.assertEqual(audit_history(q,end,reviewed=True)['rotations'],1)

if __name__=='__main__': unittest.main(verbosity=2)
