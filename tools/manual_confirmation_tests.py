"""Isolated PostgreSQL confirmation and interrupted operation tests."""
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools import dynamic_fifo_tests as baseline
from tools.manual_admission_tests import update
from tools.admission_tests import observation
from tools.dynamic_fifo_tests import P,V,TOKEN
from tools.postgres_tests import client,KEY
from delta_ledger import LedgerError,canonical,sha
from manual_confirmation_ledger import ManualConfirmationLedger
from manual_copy_fixture import ManualScript,run_manual_copy
from manual_confirmation_fixture import run_confirmation
from reviewed_quarantine_ledger import review_body
from attempt_dispatch_fixture import ScriptedTransport

class ConfirmationTests(unittest.TestCase):
    def setUp(self):
        self.reviewer=Ed25519PrivateKey.generate()
        def factory(connect,scope,key,pub,**kw):
            return ManualConfirmationLedger(connect,scope,key,pub,self.reviewer.public_key(),**kw)
        with patch.object(baseline,'DynamicFifoLedger',side_effect=factory):
            baseline.DynamicTests.setUp(self)
        self.c=baseline.DynamicTests.coord(self)
        self.c.ingest_manual(self.signer,[update(1,11)],reviewed=True)
    def tearDown(self): baseline.DynamicTests.tearDown(self)
    def records(self): return self.v.manual_view(self.c.pin)['state']['manual']['records']
    def copies(self): return self.v.copy_view(self.c.pin)
    def confirmations(self): return self.v.confirmation_view(self.c.pin)
    def copy(self,outcome=None):
        t=ManualScript([outcome or dict(kind='ack',receipts=[101])])
        self.assertTrue(run_manual_copy(self.c,self.signer,t,reviewed=True))
        return t
    def confirm(self,outcome):
        t=ManualScript([outcome])
        self.assertTrue(run_confirmation(self.c,self.signer,t,reviewed=True))
        return t
    def event(self,cmd):
        self.c._pin=self.v.append(self.c.pin,cmd)
    def interrupt(self,target,*,exposed=True):
        cmd=(self.v.next_copy(self.c.pin,TOKEN)[0] if target=='copy'
             else self.v.next_confirmation(self.c.pin,TOKEN))
        self.event(cmd)
        if exposed:
            self.event(dict({k:cmd[k] for k in ('kind','action','epoch','token','op')},phase='expose'))
        return cmd['op']
    def review(self,target,op,key=None):
        row=(self.copies()['copies'] if target=='copy' else self.confirmations()['confirmations'])[op]
        cmd=dict(kind='checkpoint',action='manual_interruption',epoch=1,token=TOKEN,
                 op=op,target=target,row_sha=sha(canonical(row)))
        cmd['signature']=(key or self.reviewer).sign(review_body(self.scope,self.c.pin,cmd)).hex()
        return cmd
    def test_confirmation_success_without_repeat_copy(self):
        self.copy(); t=self.confirm(dict(kind='ack',message_id=301))
        self.assertEqual(t.calls,[('sendMessage',dict(chat_id=123,text='✅ Published to VIP. Source message ID(s): 11'))])
        self.assertFalse(run_confirmation(self.c,self.signer,t,reviewed=True))
        self.assertFalse(run_manual_copy(self.c,self.signer,t,reviewed=True))
        self.assertEqual(self.records()['11']['destination_id'],101)
    def test_unknown_confirmation_preserves_original_copy(self):
        self.copy(); t=self.confirm(dict(kind='unknown'))
        self.assertEqual(next(iter(self.confirmations()['confirmations'].values()))['phase'],'unknown')
        self.assertFalse(run_confirmation(self.c,self.signer,t,reviewed=True))
        self.assertFalse(run_manual_copy(self.c,self.signer,t,reviewed=True))
        self.assertEqual(self.records()['11']['status'],'acknowledged')
    def test_confirmation_429_blocks_new_copy(self):
        self.copy(); self.confirm(dict(kind='rate_limited',retry_after=30))
        self.c.ingest_manual(self.signer,[update(2,12)],reviewed=True)
        self.assertIsNone(self.v.next_copy(self.c.pin,TOKEN))
        self.assertEqual(self.records()['11']['destination_id'],101)
    def test_exposed_copy_review_uncertain_not_reissued(self):
        op=self.interrupt('copy')
        self.assertIsNone(self.v.next_copy(self.c.pin,TOKEN))
        self.event(self.review('copy',op))
        self.assertEqual(self.records()['11']['status'],'uncertain')
        self.assertIsNone(self.copies()['active'])
        self.assertIsNone(self.v.next_copy(self.c.pin,TOKEN))
        self.assertIn('uncertain',self.confirm(dict(kind='ack',message_id=301)).calls[0][1]['text'])
    def test_unexposed_copy_review_terminal_without_send(self):
        op=self.interrupt('copy',exposed=False)
        self.event(self.review('copy',op))
        self.assertEqual(self.records()['11']['status'],'failed')
        self.assertIsNone(self.v.next_copy(self.c.pin,TOKEN))
    def test_interrupted_confirmation_never_recopies(self):
        self.copy(); op=self.interrupt('confirmation')
        self.event(self.review('confirmation',op))
        self.assertEqual(self.confirmations()['confirmations'][op]['phase'],'unknown')
        self.assertIsNone(self.v.next_confirmation(self.c.pin,TOKEN))
        self.assertEqual(self.records()['11']['destination_id'],101)
    def test_wrong_reviewer_and_stale_pin_denied(self):
        op=self.interrupt('copy')
        with self.assertRaises(LedgerError): self.event(self.review('copy',op,self.signer))
        cmd=self.review('copy',op)
        self.c.admit('a'*64,observation('A-USDT'))
        with self.assertRaises(LedgerError): self.event(cmd)
        self.assertEqual(self.copies()['active'],op)
    def test_confirmation_receipt_collision_blocks_alert(self):
        self.copy(); self.confirm(dict(kind='ack',message_id=301))
        self.c.admit('a'*64,observation('A-USDT')); self.c.advance()
        t=ScriptedTransport({P:[dict(kind='ack',message_id=301)],V:[dict(kind='ack',message_id=202)]})
        with self.assertRaises(LedgerError): self.c.dispatch(self.signer,t).run()
        self.assertTrue(self.c.stopped)
    def test_review_rollback_preserves_active(self):
        op=self.interrupt('copy'); before=self.copies()
        def fault(stage,p):
            if stage=='before_commit': raise OSError('fixture rollback')
        with self.assertRaises(OSError):
            self.v.append(self.c.pin,self.review('copy',op),_fault=fault)
        self.assertEqual(self.copies(),before)
    def test_reopen_exact_pin_preserves_review(self):
        op=self.interrupt('copy')
        self.event(self.review('copy',op))
        reopened=ManualConfirmationLedger(client,self.scope,KEY,self.signer.public_key(),
                                          self.reviewer.public_key(),synthetic_only=True)
        self.assertEqual(reopened.confirmation_view(self.c.pin),self.confirmations())
        self.assertFalse(self.confirmations()['authorized_to_send'])

if __name__=='__main__': unittest.main(verbosity=2)
