import unittest
from attempt_policy import Attempt, transition

class AttemptTests(unittest.TestCase):
    def exposed(self):
        return transition(transition(Attempt(), 'intent', 0), 'expose', 1)
    def test_confirmed_receipt_is_terminal(self):
        a=transition(self.exposed(),'ack',2,message_id=42)
        self.assertEqual(a.message_id,42)
        for e in ['intent','expose','confirmed_rejection','unknown','cancel_before_exposure']:
            with self.assertRaises(ValueError): transition(a,e,3)
    def test_lost_response_blocks_retry(self):
        a=transition(self.exposed(),'unknown',2)
        with self.assertRaises(ValueError): transition(a,'intent',100000)
    def test_unknown_does_not_block_independent_destination(self):
        private=transition(self.exposed(),'unknown',2)
        vip=transition(self.exposed(),'ack',2,message_id=42)
        self.assertEqual((private.phase,vip.phase),('uncertain','acknowledged'))
    def test_confirmed_rejection_respects_delay(self):
        a=transition(self.exposed(),'confirmed_rejection',2,retry_after_ms=30000)
        with self.assertRaises(ValueError): transition(a,'intent',30001)
        self.assertEqual(transition(a,'intent',30002).number,2)
    def test_no_exposure_does_not_consume_attempt(self):
        a=transition(Attempt(),'intent',0)
        self.assertEqual(transition(a,'cancel_before_exposure',1),Attempt())
    def test_cannot_cancel_exposed_request(self):
        with self.assertRaises(ValueError): transition(self.exposed(),'cancel_before_exposure',2)
    def test_attempt_limit(self):
        a=Attempt()
        for i in range(4):
            a=transition(a,'intent',i*3)
            a=transition(a,'expose',i*3+1)
            a=transition(a,'confirmed_rejection',i*3+2)
        self.assertEqual(a.phase,'exhausted')
        with self.assertRaises(ValueError): transition(a,'intent',100)
    def test_invalid_receipt(self):
        for mid in [False,0,-1,2**63,'42']:
            with self.assertRaises(ValueError): transition(self.exposed(),'ack',2,message_id=mid)
    def test_ack_before_expose_denied(self):
        with self.assertRaises(ValueError): transition(Attempt(),'ack',1,message_id=42)
    def test_invalid_delay(self):
        with self.assertRaises(ValueError): transition(self.exposed(),'confirmed_rejection',2,retry_after_ms=-1)

if __name__=='__main__': unittest.main()
