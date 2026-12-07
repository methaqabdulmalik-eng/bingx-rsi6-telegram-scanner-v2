"""Real isolated PostgreSQL tests for one-scope shared fixture 429 cooldown."""
import unittest
from unittest.mock import patch
from tools import attempt_dispatch_tests as baseline
from tools.attempt_dispatch_tests import PRIVATE,VIP
from attempt_dispatch_fixture import SyntheticAttemptDispatch,ScriptedTransport
from cooldown_attempt_ledger import CooldownAttemptLedger
from attempt_postgres_ledger import AttemptPostgresLedger
from attempt_replay import operation_id
from delta_ledger import LedgerError

class CooldownTests(unittest.TestCase):
    def setUp(self):
        with patch.object(baseline,'AttemptPostgresLedger',CooldownAttemptLedger):
            baseline.AttemptDispatchTests.setUp(self)
        self.bridge=lambda responses: baseline.AttemptDispatchTests.bridge(self,responses)
        self.ack=lambda mid: baseline.AttemptDispatchTests.ack(self,mid)
        self.phases=lambda result: baseline.AttemptDispatchTests.phases(self,result)

    def tearDown(self):
        baseline.AttemptDispatchTests.tearDown(self)

    def test_first_429_defers_both_destinations(self):
        b,t=self.bridge({PRIVATE:[dict(kind='confirmed_rejection',retry_after=30)],
                         VIP:[self.ack(202)]})
        r=b.run()
        self.assertEqual(self.phases(r),{PRIVATE:'pending',VIP:'pending'})
        self.assertGreater(r['bot_retry_at_ms'],r['clock'])
        self.assertEqual([p['chat_id'] for p in t.calls],[PRIVATE])
        b.run()
        self.assertEqual(len(t.calls),1)
        self.assertFalse(b.failed)

    def test_resume_after_cooldown(self):
        b,t=self.bridge({PRIVATE:[dict(kind='confirmed_rejection',retry_after=1),self.ack(101)],
                         VIP:[self.ack(202)]})
        r=b.run()
        with patch.object(self.v,'_now',return_value=r['bot_retry_at_ms']):
            self.assertTrue(b.run()['initial_acks_complete'])
        self.assertEqual([p['chat_id'] for p in t.calls],[PRIVATE,PRIVATE,VIP])

    def test_second_429_preserves_first_ack(self):
        b,t=self.bridge({PRIVATE:[self.ack(101)],
                         VIP:[dict(kind='confirmed_rejection',retry_after=1),self.ack(202)]})
        r=b.run()
        self.assertEqual(self.phases(r),{PRIVATE:'acknowledged',VIP:'pending'})
        with patch.object(self.v,'_now',return_value=r['bot_retry_at_ms']):
            self.assertTrue(b.run()['initial_acks_complete'])
        self.assertEqual([p['chat_id'] for p in t.calls],[PRIVATE,VIP,VIP])

    def test_unknown_does_not_start_shared_cooldown(self):
        b,t=self.bridge({PRIVATE:[dict(kind='unknown')],VIP:[self.ack(202)]})
        r=b.run()
        self.assertEqual(self.phases(r),{PRIVATE:'uncertain',VIP:'acknowledged'})
        self.assertEqual(r['bot_retry_at_ms'],0)
        self.assertEqual(len(t.calls),2)

    def test_reopen_exact_pin_preserves_cooldown(self):
        b,t=self.bridge({PRIVATE:[dict(kind='confirmed_rejection',retry_after=30)]})
        r=b.run()
        reopened=CooldownAttemptLedger(self.v.connect,self.scope,baseline.KEY,
                                       self.signer.public_key(),synthetic_only=True)
        transport=ScriptedTransport({PRIVATE:[self.ack(101)],VIP:[self.ack(202)]})
        resumed=SyntheticAttemptDispatch(reopened,b.pin,self.signer,self.record,transport,
                                        reviewed=True,synthetic_only=True)
        self.assertEqual(resumed.run()['bot_retry_at_ms'],r['bot_retry_at_ms'])
        self.assertEqual(transport.calls,[])

    def test_direct_intent_during_cooldown_rejected(self):
        b,t=self.bridge({PRIVATE:[dict(kind='confirmed_rejection',retry_after=30)]})
        b.run()
        with self.v._tx() as cur:
            raw,_=self.v._replay(cur,b.pin)
        s=raw['attempt_state']; d=next(d for d in s.destinations if d.chat==VIP)
        cmd=dict(kind='checkpoint',action='attempt',epoch=s.epoch,token=s.owner,
                 event_kind='intent',destination=VIP,generation=1,
                 operation=operation_id(s,d,1),payload_sha=d.payload_sha)
        with self.assertRaises(LedgerError):
            self.v.append(b.pin,cmd)
        self.assertEqual(self.phases(self.v.inspect(b.pin))[VIP],'pending')

    def test_prior_format_cannot_read_cooldown_scope(self):
        old=AttemptPostgresLedger(self.v.connect,self.scope,baseline.KEY,
                                  self.signer.public_key(),synthetic_only=True)
        with self.assertRaises(LedgerError): old.inspect(self.pin)

if __name__=='__main__': unittest.main(verbosity=2)
