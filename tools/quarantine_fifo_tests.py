"""Isolated PostgreSQL quarantine tests; no network."""
import unittest
from unittest.mock import patch
from tools import dynamic_fifo_tests as baseline
from tools.dynamic_fifo_tests import P,V,TOKEN
from tools.admission_tests import observation
from tools.postgres_tests import client,KEY
from delta_ledger import LedgerError
from quarantine_fifo_ledger import QuarantineFifoLedger
from dynamic_fifo_ledger import DynamicFifoLedger
from attempt_dispatch_fixture import ScriptedTransport

class QuarantineTests(unittest.TestCase):
    def setUp(self):
        with patch.object(baseline,'DynamicFifoLedger',QuarantineFifoLedger):
            baseline.DynamicTests.setUp(self)
    def tearDown(self):
        baseline.DynamicTests.tearDown(self)
    add=baseline.DynamicTests.add
    coord=baseline.DynamicTests.coord
    view=baseline.DynamicTests.view
    transport=baseline.DynamicTests.transport

    def blocked_head(self,extra=True):
        self.add('a'*64,observation('A-USDT'))
        if extra: self.add('b'*64,observation('B-USDT'))
        c=self.coord(); c.advance()
        t=ScriptedTransport({P:[dict(kind='unknown')],V:[dict(kind='ack',message_id=202)]})
        r=c.dispatch(self.signer,t).run()
        self.assertFalse(r['initial_acks_complete'])
        self.assertEqual(len(t.calls),2)
        return c

    def test_blocked_head_moves_and_other_pair_delivers(self):
        c=self.blocked_head()
        c.quarantine(reviewed=True)
        v=self.view(c.pin)
        self.assertEqual([e['id'] for e in v['queue']['items']],[2])
        self.assertEqual(v['held']['1']['entry']['id'],1)
        self.assertEqual(v['held']['1']['reason'],'unresolved_delivery')
        self.assertEqual(v['history'],{})
        self.assertEqual(v['blocked'],{'a-usdt|1h':'1'})
        c.advance()
        self.assertTrue(c.dispatch(self.signer,self.transport(301)).run()['initial_acks_complete'])
        c.settle()
        self.assertEqual(set(self.view(c.pin)['history']),{'2'})
        self.assertEqual(set(self.view(c.pin)['held']),{'1'})

    def test_same_pair_followups_are_held_without_send(self):
        c=self.blocked_head(extra=False)
        c.admit('b'*64,observation('A-USDT',50))
        c.admit('c'*64,observation('A-USDT',99))
        c.admit('d'*64,observation('B-USDT'))
        c.quarantine(reviewed=True)
        c.advance(); c.advance()
        v=self.view(c.pin)
        self.assertEqual(set(v['held']),{'1','2','3'})
        self.assertEqual(v['held']['2']['entry']['snapshot']['rsi'],50)
        self.assertEqual(v['held']['3']['entry']['snapshot']['rsi'],99)
        self.assertIsNone(v['held']['2']['attempt'])
        self.assertIsNone(v['bound_head'])
        c.advance()
        self.assertEqual(self.view(c.pin)['bound_head']['key'],'B-USDT|1h')

    def test_preserve_receipt_and_unknown_attempt_on_reopen(self):
        c=self.blocked_head()
        c.quarantine(reviewed=True)
        v=self.view(c.pin)
        d={x['chat']:x for x in v['held']['1']['attempt']['destinations']}
        self.assertEqual(d[P]['attempt']['phase'],'uncertain')
        self.assertEqual(d[V]['attempt']['message_id'],202)
        self.assertFalse(v['authorized_to_send'])
        reopened=QuarantineFifoLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        self.assertEqual(reopened.fifo_view(c.pin),v)

    def test_quarantined_receipt_target_cannot_be_reused(self):
        c=self.blocked_head(); c.quarantine(reviewed=True); c.advance()
        t=ScriptedTransport({P:[dict(kind='ack',message_id=301)],V:[dict(kind='ack',message_id=202)]})
        with self.assertRaises(LedgerError): c.dispatch(self.signer,t).run()
        self.assertTrue(c.stopped)
        self.assertEqual(set(self.view(c.pin)['held']),{'1'})

    def test_pending_and_completed_heads_cannot_be_held(self):
        self.add('a'*64,observation())
        c=self.coord(); c.advance()
        with self.assertRaises(LedgerError): self.v.quarantine(c.pin,TOKEN,reviewed=True)
        c.dispatch(self.signer,self.transport()).run()
        with self.assertRaises(LedgerError): self.v.quarantine(c.pin,TOKEN,reviewed=True)
        c.settle()
        self.assertEqual(self.view(c.pin)['held'],{})

    def test_shared_429_not_a_quarantine_reason(self):
        self.add('a'*64,observation())
        c=self.coord(); c.advance()
        t=ScriptedTransport({P:[dict(kind='confirmed_rejection',retry_after=30)]})
        r=c.dispatch(self.signer,t).run()
        self.assertGreater(r['bot_retry_at_ms'],r['clock'])
        with self.assertRaises(LedgerError): self.v.quarantine(c.pin,TOKEN,reviewed=True)
        self.assertEqual(self.view(c.pin)['held'],{})

    def test_unreviewed_and_wrong_owner_refused(self):
        c=self.blocked_head()
        with self.assertRaises(LedgerError): c.quarantine()
        with self.assertRaises(LedgerError): self.v.quarantine(c.pin,'b'*64,reviewed=True)
        self.assertEqual(self.view(c.pin)['held'],{})

    def test_rollback_preserves_active_head(self):
        c=self.blocked_head(); before=self.view(c.pin)
        def fault(stage,p):
            if stage=='before_commit': raise OSError('fixture rollback')
        with self.assertRaises(OSError):
            self.v.quarantine(c.pin,TOKEN,reviewed=True,_fault=fault)
        self.assertEqual(self.view(c.pin),before)

    def test_capacity_rejects_without_discard(self):
        c=self.blocked_head(); before=self.view(c.pin)
        with patch('quarantine_fifo_ledger.MAX_HELD',0):
            with self.assertRaises(LedgerError): self.v.quarantine(c.pin,TOKEN,reviewed=True)
        self.assertEqual(self.view(c.pin),before)

    def test_old_format_refused(self):
        old=DynamicFifoLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        with self.assertRaises(LedgerError): old.fifo_view(self.pin)

if __name__=='__main__': unittest.main(verbosity=2)
