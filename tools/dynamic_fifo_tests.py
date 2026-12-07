"""Real PostgreSQL tests for bounded dynamic FIFO admission and coordination."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import secrets
import threading
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools.admission_tests import s,observation
from tools.postgres_tests import admin,client,KEY
from delta_ledger import GENESIS,LedgerError
from signal_outbox import empty
from dynamic_fifo_ledger import DynamicFifoLedger
from dynamic_fifo_coordinator import DynamicFifoCoordinator
from zone_fifo_ledger import ZoneFifoLedger
from attempt_dispatch_fixture import ScriptedTransport
from tools.fifo_attempt_tests import P,V,TOKEN

class DynamicTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.network=stack.enter_context(patch('requests.sessions.Session.request',side_effect=AssertionError('network forbidden')))
        self.live=stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('live forbidden')))
        for name,value in [('session_stopping',lambda:False),('_freshness_policy',None),
                           ('TELEGRAM_CHAT_ID',P),('TELEGRAM_CHANNEL_ID',V)]:
            stack.enter_context(patch.object(s,name,value))
        self.scope='fixture/'+secrets.token_hex(10)
        self.signer=Ed25519PrivateKey.generate()
        self.v=DynamicFifoLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        self.v.bootstrap(admin)
        p=self.v.append(GENESIS,dict(kind='claim',epoch=1,token=TOKEN,ttl=60000))
        self.pin=self.v.append(p,dict(kind='checkpoint',action='bind_fifo',epoch=1,
                                token=TOKEN,queue=empty(),owner_chat=P,vip_chat=V))

    def add(self,sid,snapshot,**kw):
        self.pin,eid=self.v.admit(self.pin,TOKEN,sid,snapshot,reviewed=True,**kw)
        return eid

    def coord(self):
        return DynamicFifoCoordinator(self.v,self.pin,TOKEN,reviewed=True,synthetic_only=True)

    def view(self,pin=None): return self.v.fifo_view(self.pin if pin is None else pin)

    def transport(self,mid=101):
        return ScriptedTransport({P:[dict(kind='ack',message_id=mid)],V:[dict(kind='ack',message_id=mid+1)]})

    def tearDown(self):
        self.network.assert_not_called(); self.live.assert_not_called()

    def test_empty_start_and_append_after_drain(self):
        self.assertEqual(self.view()['queue'],empty())
        self.assertEqual(self.add('a'*64,observation('A-USDT')),1)
        c=self.coord(); c.advance()
        self.assertTrue(c.dispatch(self.signer,self.transport()).run()['initial_acks_complete'])
        c.settle()
        self.assertEqual(self.view(c.pin)['queue']['items'],[])
        self.assertEqual(c.admit('b'*64,observation('B-USDT')),2)
        c.advance()
        self.assertTrue(c.dispatch(self.signer,self.transport(201)).run()['initial_acks_complete'])
        c.settle()
        self.assertEqual(set(self.view(c.pin)['history']),{'1','2'})

    def test_idempotent_submission_after_settlement(self):
        snap=observation('A-USDT',50)
        self.add('a'*64,snap)
        c=self.coord(); c.advance(); self.pin=c.pin
        old=self.pin
        self.assertEqual(self.add('a'*64,snap),1)
        self.assertEqual(self.pin,old)
        self.assertEqual(self.view()['queue']['items'],[])

    def test_same_id_different_payload_denied(self):
        self.add('a'*64,observation('A-USDT'))
        old=self.view()
        with self.assertRaises(LedgerError): self.add('a'*64,observation('B-USDT'))
        self.assertEqual(self.view(),old)

    def test_invalid_observation_no_acceptance(self):
        for snap in [observation('RATS-USDT'),dict(observation(),timeframe='1d')]:
            with self.assertRaises(LedgerError): self.add('a'*64,snap)
        self.assertEqual(self.view()['queue'],empty())

    def test_capacity_rejects_without_dropping_head(self):
        self.add('a'*64,observation())
        old=self.view()
        with patch('dynamic_fifo_ledger.MAX_ITEMS',1):
            with self.assertRaises(LedgerError): self.add('b'*64,observation('B-USDT'))
        self.assertEqual(self.view(),old)

    def test_rollback_before_commit(self):
        def fault(stage,p):
            if stage=='before_commit': raise OSError('fixture rollback')
        with self.assertRaises(OSError): self.add('a'*64,observation(),_fault=fault)
        self.assertEqual(self.view()['queue'],empty())

    def test_lost_reply_requires_reviewed_new_pin(self):
        snap=observation(); pins=[]
        def fault(stage,p):
            if stage=='after_commit': pins.append(p); raise OSError('fixture lost reply')
        with self.assertRaises(OSError): self.add('a'*64,snap,_fault=fault)
        with self.assertRaises(LedgerError): self.view()
        self.pin=pins[0]; old=self.pin
        self.assertEqual(self.add('a'*64,snap),1)
        self.assertEqual(self.pin,old)

    def test_concurrent_uncoordinated_admission_cas(self):
        old=self.pin; barrier=threading.Barrier(2)
        def work(sid,snap):
            barrier.wait(timeout=5)
            try: return self.v.admit(old,TOKEN,sid,snap,reviewed=True)
            except LedgerError: return None
        with ThreadPoolExecutor(2) as ex:
            a=ex.submit(work,'a'*64,observation('A-USDT'))
            b=ex.submit(work,'b'*64,observation('B-USDT'))
            results=[x for x in (a.result(timeout=10),b.result(timeout=10)) if x is not None]
        self.assertEqual(len(results),1)
        self.pin=results[0][0]
        self.assertEqual(len(self.view()['queue']['items']),1)

    def test_admit_during_scripted_transport_without_locking_it(self):
        self.add('a'*64,observation('A-USDT'))
        c=self.coord(); c.advance()
        t=self.transport(); b=c.dispatch(self.signer,t)
        started=threading.Event(); release=threading.Event()
        take=t.take
        def paused(payload):
            if payload['chat_id']==P:
                started.set()
                if not release.wait(timeout=10): raise RuntimeError('fixture gate timeout')
            return take(payload)
        with patch.object(t,'take',side_effect=paused),ThreadPoolExecutor(2) as ex:
            future=ex.submit(b.run)
            try:
                self.assertTrue(started.wait(timeout=5))
                admission=ex.submit(c.admit,'b'*64,observation('B-USDT'))
                self.assertEqual(admission.result(timeout=5),2)
                self.assertEqual([e['id'] for e in self.view(c.pin)['queue']['items']],[1,2])
                with self.assertRaises(LedgerError): c.settle()
            finally:
                release.set()
            self.assertTrue(future.result(timeout=10)['initial_acks_complete'])
        c.settle()
        self.assertEqual([e['id'] for e in self.view(c.pin)['queue']['items']],[2])
        self.assertEqual(len(t.calls),2)

    def test_shared_coordinator_serializes_concurrent_admission(self):
        c=self.coord(); barrier=threading.Barrier(2)
        def work(sid,snap):
            barrier.wait(timeout=5)
            return c.admit(sid,snap)
        with ThreadPoolExecutor(2) as ex:
            a=ex.submit(work,'a'*64,observation('A-USDT'))
            b=ex.submit(work,'b'*64,observation('B-USDT'))
            self.assertEqual(sorted([a.result(timeout=10),b.result(timeout=10)]),[1,2])
        self.assertEqual(len(self.view(c.pin)['submissions']),2)

    def test_ambiguous_admission_stops_coordinator(self):
        c=self.coord(); pins=[]
        def fault(stage,p):
            if stage=='after_commit': pins.append(p); raise OSError('fixture lost reply')
        with self.assertRaises(OSError):
            c.admit('a'*64,observation(),_fault=fault)
        self.assertTrue(c.stopped)
        with self.assertRaises(LedgerError): c.admit('b'*64,observation('B-USDT'))
        self.assertEqual(len(self.view(pins[0])['queue']['items']),1)

    def test_old_format_cannot_read_dynamic_scope(self):
        old=ZoneFifoLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        with self.assertRaises(LedgerError): old.fifo_view(self.pin)

if __name__=='__main__': unittest.main(verbosity=2)
