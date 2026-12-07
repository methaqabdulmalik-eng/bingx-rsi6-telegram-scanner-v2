"""PostgreSQL timing-edit fixture tests; no live effects."""
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools import dynamic_fifo_tests as baseline
from tools.dynamic_fifo_tests import P,V,TOKEN
from tools.admission_tests import observation
from tools.postgres_tests import client,KEY
from delta_ledger import LedgerError
from timing_edit_ledger import TimingEditLedger
from reviewed_quarantine_ledger import ReviewedQuarantineLedger
from attempt_dispatch_fixture import ScriptedTransport

class TimingTests(unittest.TestCase):
    def setUp(self):
        self.reviewer=Ed25519PrivateKey.generate()
        def factory(connect,scope,key,pub,**kw):
            return TimingEditLedger(connect,scope,key,pub,self.reviewer.public_key(),**kw)
        with patch.object(baseline,'DynamicFifoLedger',side_effect=factory):
            baseline.DynamicTests.setUp(self)
        self.add('a'*64,observation('A-USDT'))
        self.c=self.coord(); self.c.advance()

    def tearDown(self): baseline.DynamicTests.tearDown(self)
    add=baseline.DynamicTests.add
    coord=baseline.DynamicTests.coord
    view=baseline.DynamicTests.view

    def run_edits(self,edits):
        t=ScriptedTransport({P:[dict(kind='ack',message_id=101)],V:[dict(kind='ack',message_id=202)]},edits=edits)
        b=self.c.dispatch(self.signer,t)
        r=b.run()
        self.assertTrue(r['initial_acks_complete'])
        return b,t

    def phases(self):
        return {r['chat']:r['phase'] for r in self.v.edit_view(self.c.pin).values()}

    def test_both_edits_ack_and_no_duplicate_send(self):
        b,t=self.run_edits({P:[dict(kind='ack',message_id=101)],V:[dict(kind='ack',message_id=202)]})
        self.assertEqual(self.phases(),{P:'ack',V:'ack'})
        b.run()
        self.assertEqual(len(t.calls),2); self.assertEqual(len(t.edit_calls),2)
        self.c.settle()
        self.assertEqual(len(self.v.edit_view(self.c.pin)),2)

    def test_edit_unknown_preserves_other_edit_and_settlement(self):
        b,t=self.run_edits({P:[dict(kind='unknown')],V:[dict(kind='ack',message_id=202)]})
        self.assertEqual(self.phases(),{P:'unknown',V:'ack'})
        self.c.settle()
        self.assertEqual(set(self.view(self.c.pin)['history']),{'1'})
        self.assertEqual(len(t.calls),2)

    def test_missing_edits_are_durably_deferred(self):
        b,t=self.run_edits({})
        self.assertEqual(self.phases(),{P:'deferred',V:'deferred'})
        self.assertEqual(t.edit_calls,[])
        self.c.settle()

    def test_edit_429_defers_other_edit_and_keeps_ack(self):
        b,t=self.run_edits({P:[dict(kind='confirmed_rejection',retry_after=30)],V:[dict(kind='ack',message_id=202)]})
        self.assertEqual(self.phases(),{P:'confirmed_rejection',V:'deferred'})
        self.assertEqual(len(t.edit_calls),1)
        r=self.v.inspect(self.c.pin)
        self.assertGreater(r['bot_retry_at_ms'],r['clock'])
        self.c.settle()

    def test_bad_edit_receipt_stops_without_resend(self):
        t=ScriptedTransport({P:[dict(kind='ack',message_id=101)],V:[dict(kind='ack',message_id=202)]},
                            edits={P:[dict(kind='ack',message_id=999)]})
        with self.assertRaises(LedgerError): self.c.dispatch(self.signer,t).run()
        self.assertTrue(self.c.stopped)
        self.assertEqual(len(t.calls),2)
        self.assertTrue(self.v.inspect(self.c.pin)['initial_acks_complete'])

    def test_reopen_retains_optional_outcomes(self):
        self.run_edits({P:[dict(kind='unknown')]}); self.c.settle()
        v=TimingEditLedger(client,self.scope,KEY,self.signer.public_key(),self.reviewer.public_key(),synthetic_only=True)
        self.assertEqual(v.edit_view(self.c.pin),self.v.edit_view(self.c.pin))

    def test_old_reader_refused(self):
        v=ReviewedQuarantineLedger(client,self.scope,KEY,self.signer.public_key(),self.reviewer.public_key(),synthetic_only=True)
        with self.assertRaises(LedgerError): v.fifo_view(self.c.pin)

    def test_duplicate_intent_refused(self):
        b,t=self.run_edits({})
        row=next(r for r in self.v.edit_view(self.c.pin).values() if r['chat']==P)
        with self.assertRaises(LedgerError): b._edit_event('intent',P,payload=row['payload'])
        self.assertEqual(len(t.calls),2)

    def test_timing_payload_preserves_original_content(self):
        b,t=self.run_edits({P:[dict(kind='ack',message_id=101)]})
        self.assertIn('Coin: A-USDT',t.edit_calls[0]['text'])
        self.assertNotIn('Send Time: Pending',t.edit_calls[0]['text'])
        self.assertNotIn('Total Delay: Pending',t.edit_calls[0]['text'])

if __name__=='__main__': unittest.main(verbosity=2)
