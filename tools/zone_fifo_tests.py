"""Real PostgreSQL, completed-zone transitions and no-send terminal observations."""
from contextlib import ExitStack
import secrets
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools.admission_tests import s,observation
from tools.postgres_tests import admin,client,KEY
from delta_ledger import GENESIS,LedgerError
from delivery_state import SESSION_ID
from zone_fifo_ledger import ZoneFifoLedger
from sequential_fifo_ledger import SequentialFifoLedger
from attempt_dispatch_fixture import SyntheticAttemptDispatch,ScriptedTransport
from tools.fifo_attempt_tests import P,V,TOKEN

class ZoneTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.network=stack.enter_context(patch('requests.sessions.Session.request',side_effect=AssertionError('network forbidden')))
        self.live=stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('live forbidden')))
        for name,value in [('session_stopping',lambda:False),('_freshness_policy',None),
                           ('TELEGRAM_CHAT_ID',P),('TELEGRAM_CHANNEL_ID',V)]:
            stack.enter_context(patch.object(s,name,value))
        self.scope='fixture/'+secrets.token_hex(10)
        self.signer=Ed25519PrivateKey.generate()
        self.v=ZoneFifoLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        self.v.bootstrap(admin)
        self.pin=self.v.append(GENESIS,dict(kind='claim',epoch=1,token=TOKEN,ttl=60000))

    def bind(self,rsis):
        entries=[dict(id=i,session=SESSION_ID,snapshot=observation('A-USDT',rsi))
                 for i,rsi in enumerate(rsis,1)]
        # Distinct candle observations even in the same zone.
        for e in entries: e['snapshot']['candle_time']+=e['id']*3600000
        self.q=dict(version=1,next_id=len(entries)+1,items=entries)
        self.pin=self.v.append(self.pin,dict(kind='checkpoint',action='bind_fifo',epoch=1,
                            token=TOKEN,queue=self.q,owner_chat=P,vip_chat=V))

    def view(self): return self.v.fifo_view(self.pin)
    def advance(self): self.pin=self.v.advance(self.pin,TOKEN,reviewed=True)
    def bridge(self,rows):
        t=ScriptedTransport(rows)
        b=SyntheticAttemptDispatch(self.v,self.pin,self.signer,self.view()['bound_head']['record'],
                                   t,reviewed=True,synthetic_only=True)
        return b,t

    def deliver(self,mid):
        b,t=self.bridge({P:[dict(kind='ack',message_id=mid)],V:[dict(kind='ack',message_id=mid+1)]})
        self.assertTrue(b.run()['initial_acks_complete'])
        self.pin=b.pin
        self.pin=self.v.settle(self.pin,TOKEN,reviewed=True)
        self.assertEqual(len(t.calls),2)
        return b

    def tearDown(self):
        self.network.assert_not_called(); self.live.assert_not_called()

    def test_repeat_suppressed_without_receipt(self):
        self.bind([5,4]); self.deliver(101); self.advance()
        view=self.view()
        self.assertEqual(view['observations']['2']['status'],'duplicate_suppressed')
        self.assertEqual(set(view['history']),{'1'})
        self.assertEqual(view['queue']['items'],[])
        self.assertIsNone(view['bound_head'])

    def test_neutral_then_same_direction_rearms(self):
        self.bind([4,50,4]); self.deliver(101); self.advance()
        self.assertEqual(self.view()['zones'],{})
        self.assertEqual(self.view()['observations']['2']['status'],'rearmed')
        self.advance(); self.deliver(201)
        self.assertEqual(set(self.view()['history']),{'1','3'})

    def test_direct_reversal_then_short_repeat(self):
        self.bind([5,98,99]); self.deliver(101); self.advance()
        self.assertEqual(self.view()['bound_head']['record']['direction'],'short')
        self.deliver(201); self.advance()
        self.assertEqual(self.view()['zones'],{'A-USDT|1h':'short'})
        self.assertEqual(self.view()['observations']['3']['status'],'duplicate_suppressed')

    def test_initial_and_consecutive_neutral(self):
        self.bind([6,97,98])
        self.assertEqual(self.view()['observations']['1']['status'],'neutral')
        self.advance()
        self.assertEqual(self.view()['observations']['2']['status'],'neutral')
        self.advance(); self.deliver(101)
        self.assertEqual(set(self.view()['history']),{'3'})

    def test_unresolved_head_blocks_neutral(self):
        self.bind([4,50])
        b,t=self.bridge({P:[dict(kind='unknown')],V:[dict(kind='ack',message_id=202)]})
        b.run(); self.pin=b.pin
        with self.assertRaises(LedgerError): self.advance()
        self.assertEqual(self.view()['queue'],self.q)

    def test_no_send_terminal_rollback(self):
        self.bind([4,50]); self.deliver(101)
        old=self.view()
        def fault(stage,p):
            if stage=='before_commit': raise OSError('fixture rollback')
        with self.assertRaises(OSError):
            self.v.advance(self.pin,TOKEN,reviewed=True,_fault=fault)
        self.assertEqual(self.view(),old)
        self.advance()

    def test_reopen_preserves_zones_and_observation_history(self):
        self.bind([4,4,50]); self.deliver(101); self.advance(); self.advance()
        reopened=ZoneFifoLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        self.assertEqual(reopened.fifo_view(self.pin),self.view())
        self.assertFalse(self.view()['authorized_to_send'])

    def test_no_send_does_not_create_attempt(self):
        self.bind([50])
        self.assertFalse(self.v.inspect(self.pin)['initial_acks_complete'])
        self.assertEqual(self.v.inspect(self.pin)['destinations'],[])
        with self.assertRaises(LedgerError): self.v.settle(self.pin,TOKEN,reviewed=True)

    def test_old_scope_reader_refused(self):
        self.bind([50])
        old=SequentialFifoLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        with self.assertRaises(LedgerError): old.fifo_view(self.pin)

if __name__=='__main__': unittest.main(verbosity=2)
