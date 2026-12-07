"""Real isolated PostgreSQL tests for independent quarantine review."""
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools import dynamic_fifo_tests as baseline
from tools.quarantine_fifo_tests import QuarantineTests
from tools.dynamic_fifo_tests import P,V,TOKEN
from tools.admission_tests import observation
from tools.postgres_tests import client,KEY
from delta_ledger import LedgerError,canonical,sha
from reviewed_quarantine_ledger import ReviewedQuarantineLedger,review_body
from quarantine_fifo_ledger import QuarantineFifoLedger
from attempt_dispatch_fixture import ScriptedTransport

class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.reviewer=Ed25519PrivateKey.generate()
        def factory(connect,scope,key,pub,**kw):
            return ReviewedQuarantineLedger(connect,scope,key,pub,self.reviewer.public_key(),**kw)
        with patch.object(baseline,'DynamicFifoLedger',side_effect=factory):
            baseline.DynamicTests.setUp(self)
    def tearDown(self):
        baseline.DynamicTests.tearDown(self)
    add=baseline.DynamicTests.add
    coord=baseline.DynamicTests.coord
    view=baseline.DynamicTests.view
    transport=baseline.DynamicTests.transport
    blocked_head=QuarantineTests.blocked_head

    def held(self,extra=False):
        c=self.blocked_head(extra=extra)
        c.quarantine(reviewed=True)
        return c

    def command(self,c,mid=101):
        view=self.view(c.pin)
        root=view['held']['1']
        rows={i:r for i,r in view['held'].items() if r['key'].casefold()==root['key'].casefold()}
        receipts={d['chat']:dict(operation=d['operation'],
                    message_id=d['attempt']['message_id'] or mid,evidence='e'*64)
                  for d in root['attempt']['destinations']}
        cmd=dict(kind='checkpoint',action='review_quarantine',epoch=1,token=TOKEN,
                 root_id=1,rows_sha=sha(canonical(rows)),receipts=receipts)
        return self.sign(c,cmd)

    def sign(self,c,cmd,key=None):
        cmd['signature']=(key or self.reviewer).sign(review_body(self.scope,c.pin,cmd)).hex()
        return cmd

    def test_review_preserves_original_and_releases_pair(self):
        c=self.held(); before=self.view(c.pin)['held']
        c.review_quarantine(self.command(c),reviewed=True)
        v=self.view(c.pin)
        self.assertEqual(v['held'],before)
        self.assertEqual(v['blocked'],{})
        self.assertEqual(v['history']['1']['receipts'][P]['message_id'],101)
        self.assertEqual(v['history']['1']['receipts'][V]['message_id'],202)
        self.assertEqual(v['zones'],{'A-USDT|1h':'long'})
        self.assertFalse(v['authorized_to_send'])

    def test_same_direction_after_review_suppressed(self):
        c=self.held()
        c.review_quarantine(self.command(c),reviewed=True)
        c.admit('b'*64,observation('A-USDT'))
        c.advance()
        self.assertEqual(self.view(c.pin)['observations']['2']['status'],'duplicate_suppressed')

    def test_followups_retained_and_reviewed_not_sent(self):
        c=self.blocked_head(extra=False)
        c.admit('b'*64,observation('A-USDT',50))
        c.quarantine(reviewed=True); c.advance()
        c.review_quarantine(self.command(c),reviewed=True)
        v=self.view(c.pin)
        self.assertEqual(v['reviews']['1']['reviewed_not_sent'],['2'])
        self.assertIsNone(v['held']['2']['attempt'])
        self.assertNotIn('2',v['history'])

    def test_wrong_signature_or_changed_fields_rejected(self):
        c=self.held(); before=self.view(c.pin)
        cmd=self.sign(c,self.command(c),self.signer)
        with self.assertRaises(LedgerError): self.v.review(c.pin,cmd,reviewed=True)
        cmd=self.command(c); cmd['receipts'][P]['message_id']=999
        with self.assertRaises(LedgerError): self.v.review(c.pin,cmd,reviewed=True)
        self.assertEqual(self.view(c.pin),before)

    def test_known_ack_immutable_even_with_signature(self):
        c=self.held()
        cmd=self.command(c); cmd['receipts'][V]['message_id']=999
        with self.assertRaises(LedgerError): self.v.review(c.pin,self.sign(c,cmd),reviewed=True)

    def test_queued_same_pair_blocks_release(self):
        c=self.held(); c.admit('b'*64,observation('A-USDT'))
        with self.assertRaises(LedgerError): self.v.review(c.pin,self.command(c),reviewed=True)
        self.assertTrue(self.view(c.pin)['blocked'])

    def test_stale_signature_rejected(self):
        c=self.held(); cmd=self.command(c)
        c.admit('b'*64,observation('B-USDT'))
        with self.assertRaises(LedgerError): self.v.review(c.pin,cmd,reviewed=True)

    def test_new_receipt_cannot_be_reused(self):
        c=self.held(extra=True); c.review_quarantine(self.command(c),reviewed=True); c.advance()
        t=ScriptedTransport({P:[dict(kind='ack',message_id=101)],V:[dict(kind='ack',message_id=303)]})
        with self.assertRaises(LedgerError): c.dispatch(self.signer,t).run()
        self.assertTrue(c.stopped)

    def test_duplicate_and_unreviewed_denied(self):
        c=self.held(); cmd=self.command(c)
        with self.assertRaises(LedgerError): self.v.review(c.pin,cmd)
        c.review_quarantine(cmd,reviewed=True)
        with self.assertRaises(LedgerError): self.v.review(c.pin,self.sign(c,cmd),reviewed=True)

    def test_rollback_preserves_quarantine(self):
        c=self.held(); before=self.view(c.pin)
        def fault(stage,p):
            if stage=='before_commit': raise OSError('fixture rollback')
        with self.assertRaises(OSError):
            self.v.review(c.pin,self.command(c),reviewed=True,_fault=fault)
        self.assertEqual(self.view(c.pin),before)

    def test_reopen_and_old_format_refused(self):
        c=self.held(); c.review_quarantine(self.command(c),reviewed=True)
        reopened=ReviewedQuarantineLedger(client,self.scope,KEY,self.signer.public_key(),
                                          self.reviewer.public_key(),synthetic_only=True)
        self.assertEqual(reopened.fifo_view(c.pin),self.view(c.pin))
        old=QuarantineFifoLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        with self.assertRaises(LedgerError): old.fifo_view(c.pin)

    def test_case_alias_rejected(self):
        with self.assertRaises(LedgerError): self.add('a'*64,observation('a-usdt'))

if __name__=='__main__': unittest.main(verbosity=2)
