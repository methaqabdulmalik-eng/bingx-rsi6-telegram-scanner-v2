"""Real PostgreSQL tests of sequential distinct-key FIFO settlement."""
import unittest
from unittest.mock import patch
from tools import fifo_attempt_tests as baseline
from tools.fifo_attempt_tests import P,V,TOKEN
from tools.postgres_tests import KEY,client
from sequential_fifo_ledger import SequentialFifoLedger
from fifo_attempt_ledger import FifoAttemptLedger
from delta_ledger import LedgerError,canonical,sha

class SequentialTests(unittest.TestCase):
    def setUp(self):
        with patch.object(baseline,'FifoAttemptLedger',SequentialFifoLedger):
            baseline.FifoAttemptTests.setUp(self)

    def tearDown(self):
        baseline.FifoAttemptTests.tearDown(self)

    bind=baseline.FifoAttemptTests.bind
    bridge=baseline.FifoAttemptTests.bridge
    delivered=baseline.FifoAttemptTests.delivered
    finish=baseline.FifoAttemptTests.finish

    def advance(self):
        self.pin=self.v.advance(self.pin,TOKEN,reviewed=True)

    def first(self):
        self.delivered(); self.finish()

    def second(self,mid=303,vid=404):
        b,t=self.bridge({P:[dict(kind='ack',message_id=mid)],V:[dict(kind='ack',message_id=vid)]})
        result=b.run()
        self.pin=b.pin
        return result,t

    def test_two_distinct_heads_complete(self):
        self.first(); self.advance()
        r,t=self.second()
        self.assertTrue(r['initial_acks_complete'])
        self.finish()
        view=self.v.fifo_view(self.pin)
        self.assertEqual(view['queue']['items'],[])
        self.assertEqual(set(view['history']),{'1','2'})
        self.assertEqual(view['history']['1']['receipts'][P]['message_id'],101)
        self.assertEqual(view['history']['2']['receipts'][P]['message_id'],303)
        self.assertEqual(len(t.calls),2)

    def test_advance_before_settlement_denied(self):
        with self.assertRaises(LedgerError): self.advance()

    def test_advance_twice_denied(self):
        self.first(); self.advance()
        with self.assertRaises(LedgerError): self.advance()

    def test_previous_receipt_not_reused(self):
        self.first(); self.advance()
        b,t=self.bridge({P:[dict(kind='ack',message_id=101)],V:[dict(kind='ack',message_id=404)]})
        with self.assertRaises(LedgerError): b.run()
        self.assertEqual(len(t.calls),1)
        self.assertEqual(set(self.v.fifo_view(b.pin)['history']),{'1'})

    def test_advance_rollback_preserves_history(self):
        self.first()
        def fault(stage,p):
            if stage=='before_commit': raise OSError('fixture rollback')
        with self.assertRaises(OSError):
            self.v.advance(self.pin,TOKEN,reviewed=True,_fault=fault)
        self.assertEqual(self.v.fifo_view(self.pin)['settled']['entry_id'],1)
        self.advance()
        self.assertIsNone(self.v.fifo_view(self.pin)['settled'])

    def test_reopen_history_and_tail(self):
        self.first(); self.advance()
        reopened=SequentialFifoLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        view=reopened.fifo_view(self.pin)
        self.assertEqual(view['bound_head']['entry_id'],2)
        self.assertEqual(view['history']['1']['receipts'][V]['message_id'],202)
        self.assertFalse(view['authorized_to_send'])

    def test_wrong_next_head_and_unreviewed_advance(self):
        self.first()
        e=self.q['items'][1]
        with self.assertRaises(LedgerError):
            self.v.append(self.pin,dict(kind='checkpoint',action='advance_fifo',epoch=1,token=TOKEN,
                                       entry_id=1,head_sha=sha(canonical(e))))
        with self.assertRaises(LedgerError): self.v.advance(self.pin,TOKEN)

    def test_old_format_rejected(self):
        old=FifoAttemptLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        with self.assertRaises(LedgerError): old.fifo_view(self.pin)

if __name__=='__main__': unittest.main(verbosity=2)
