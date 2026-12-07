"""Real PostgreSQL and real FIFO schema; synthetic transport only."""
from contextlib import ExitStack
import secrets
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools.admission_tests import s,observation
from tools.postgres_tests import admin,client,KEY
from delta_ledger import GENESIS,LedgerError
from delivery_state import SESSION_ID
from fifo_attempt_ledger import FifoAttemptLedger
from cooldown_attempt_ledger import CooldownAttemptLedger
from attempt_dispatch_fixture import SyntheticAttemptDispatch,ScriptedTransport

P='123'
V='-100456'
TOKEN='a'*64

class FifoAttemptTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.network=stack.enter_context(patch('requests.sessions.Session.request',side_effect=AssertionError('network forbidden')))
        self.live=stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('live forbidden')))
        for name,value in [('session_stopping',lambda:False),('_freshness_policy',None),
                           ('TELEGRAM_CHAT_ID',P),('TELEGRAM_CHANNEL_ID',V)]:
            stack.enter_context(patch.object(s,name,value))
        self.scope='fixture/'+secrets.token_hex(10)
        self.signer=Ed25519PrivateKey.generate()
        self.v=FifoAttemptLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        self.v.bootstrap(admin)
        self.claim=self.v.append(GENESIS,dict(kind='claim',epoch=1,token=TOKEN,ttl=60000))
        self.q=dict(version=1,next_id=3,items=[dict(id=i,session=SESSION_ID,snapshot=observation(sym))
                    for i,sym in [(1,'A-USDT'),(2,'B-USDT')]])
        self.pin=self.v.append(self.claim,self.bind(self.q))

    def bind(self,q):
        return dict(kind='checkpoint',action='bind_fifo',epoch=1,token=TOKEN,queue=q,owner_chat=P,vip_chat=V)

    def bridge(self,rows):
        record=self.v.fifo_view(self.pin)['bound_head']['record']
        t=ScriptedTransport(rows)
        return SyntheticAttemptDispatch(self.v,self.pin,self.signer,record,t,reviewed=True,synthetic_only=True),t

    def delivered(self):
        b,t=self.bridge({P:[dict(kind='ack',message_id=101)],V:[dict(kind='ack',message_id=202)]})
        self.assertTrue(b.run()['initial_acks_complete'])
        self.pin=b.pin
        return b,t

    def finish(self):
        self.pin=self.v.settle(self.pin,TOKEN,reviewed=True)

    def tearDown(self):
        self.network.assert_not_called(); self.live.assert_not_called()

    def test_exact_head_consumed_and_tail_unchanged(self):
        b,t=self.delivered()
        self.finish()
        view=self.v.fifo_view(self.pin)
        self.assertEqual(view['queue']['items'],self.q['items'][1:])
        self.assertEqual(view['queue']['next_id'],3)
        self.assertEqual(view['settled']['receipts'][P]['message_id'],101)
        self.assertEqual(view['settled']['receipts'][V]['message_id'],202)
        self.assertFalse(view['authorized_to_send'])
        self.assertEqual(len(t.calls),2)

    def test_no_settlement_before_both_acks(self):
        b,t=self.bridge({P:[dict(kind='unknown')],V:[dict(kind='ack',message_id=202)]})
        b.run(); self.pin=b.pin
        with self.assertRaises(LedgerError): self.finish()
        self.assertEqual(self.v.fifo_view(self.pin)['queue'],self.q)

    def test_out_of_order_or_wrong_hash_rejected(self):
        self.delivered()
        h=self.v.fifo_view(self.pin)['bound_head']
        for eid,digest in [(2,h['head_sha']),(1,'0'*64)]:
            with self.assertRaises(LedgerError):
                self.v.append(self.pin,dict(kind='checkpoint',action='settle_fifo',epoch=1,
                                      token=TOKEN,entry_id=eid,head_sha=digest))
        self.assertEqual(self.v.fifo_view(self.pin)['queue'],self.q)

    def test_duplicate_settlement_and_rebinding_rejected(self):
        self.delivered(); self.finish()
        with self.assertRaises(LedgerError): self.finish()
        with self.assertRaises(LedgerError): self.v.append(self.pin,self.bind(self.q))

    def test_rollback_preserves_head(self):
        self.delivered()
        def fault(stage,p):
            if stage=='before_commit': raise OSError('fixture crash')
        with self.assertRaises(OSError): self.v.settle(self.pin,TOKEN,reviewed=True,_fault=fault)
        self.assertEqual(self.v.fifo_view(self.pin)['queue'],self.q)
        self.finish()

    def test_lost_reply_requires_exact_new_pin(self):
        self.delivered(); pins=[]
        def fault(stage,p):
            if stage=='after_commit': pins.append(p); raise OSError('fixture lost reply')
        with self.assertRaises(OSError): self.v.settle(self.pin,TOKEN,reviewed=True,_fault=fault)
        with self.assertRaises(LedgerError): self.v.fifo_view(self.pin)
        reopened=FifoAttemptLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        view=reopened.fifo_view(pins[0])
        self.assertEqual(view['queue']['items'],self.q['items'][1:])
        self.assertEqual(view['settled']['entry_id'],1)

    def test_unreviewed_and_wrong_owner_refused(self):
        self.delivered()
        with self.assertRaises(LedgerError): self.v.settle(self.pin,TOKEN)
        with self.assertRaises(LedgerError): self.v.settle(self.pin,'b'*64,reviewed=True)

    def test_legacy_reader_refused(self):
        prior=CooldownAttemptLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        with self.assertRaises(LedgerError): prior.inspect(self.pin)

if __name__=='__main__': unittest.main(verbosity=2)
