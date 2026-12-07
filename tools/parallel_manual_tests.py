"""Real PG overlap tests with controlled finite synthetic transport gates."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import threading
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools import dynamic_fifo_tests as baseline
from tools.manual_admission_tests import update
from tools.admission_tests import observation
from tools.dynamic_fifo_tests import P,V,TOKEN
from delta_ledger import LedgerError
from parallel_manual_ledger import ParallelManualLedger
from parallel_manual_coordinator import ParallelCoordinator
from manual_copy_fixture import ManualScript
from original_manual_fixture import run_original_manual
from manual_confirmation_fixture import run_confirmation
from attempt_dispatch_fixture import ScriptedTransport

class ParallelTests(unittest.TestCase):
    def setUp(self):
        self.reviewer=Ed25519PrivateKey.generate()
        def factory(connect,scope,key,pub,**kw):
            return ParallelManualLedger(connect,scope,key,pub,self.reviewer.public_key(),**kw)
        with patch.object(baseline,'DynamicFifoLedger',side_effect=factory):
            baseline.DynamicTests.setUp(self)
        self.c=ParallelCoordinator(self.v,self.pin,TOKEN,reviewed=True,synthetic_only=True)
        self.c.ingest_manual(self.signer,[update(1,11)],reviewed=True)
        self.c.admit('a'*64,observation('A-USDT'))
        self.c.advance()
    def tearDown(self): baseline.DynamicTests.tearDown(self)
    def alert(self):
        return ScriptedTransport({P:[dict(kind='ack',message_id=301)],V:[dict(kind='ack',message_id=302)]})
    def records(self): return self.v.manual_view(self.c.pin)['state']['manual']['records']
    @contextmanager
    def paused_copy(self,outcome):
        t=ManualScript([outcome]); entered=threading.Event(); release=threading.Event()
        take=t.take
        def pause(method,payload):
            entered.set()
            if not release.wait(10): raise RuntimeError('fixture gate timeout')
            return take(method,payload)
        with patch.object(t,'take',side_effect=pause),ThreadPoolExecutor(2) as ex:
            f=ex.submit(run_original_manual,self.c,self.signer,t,reviewed=True)
            try:
                self.assertTrue(entered.wait(5))
                yield t,release,f,ex
            finally:
                release.set()
            self.assertTrue(f.result(10))

    def test_alert_completes_while_manual_response_paused(self):
        with self.paused_copy(dict(kind='ack',receipts=[101])) as (t,release,f,ex):
            a=self.alert()
            b=self.c.dispatch(self.signer,a)
            self.assertTrue(ex.submit(b.run).result(8)['initial_acks_complete'])
            self.c.settle()
            self.assertFalse(f.done())
            self.assertEqual(self.records()['11']['status'],'in_flight')
        self.assertEqual(self.records()['11']['destination_id'],101)
        self.assertEqual(len(a.calls),2)
        self.assertEqual(len(t.calls),1)

    def test_manual_429_during_first_alert_response_blocks_second(self):
        with self.paused_copy(dict(kind='rate_limited',retry_after=30)) as (t,release,f,ex):
            a=self.alert(); started=threading.Event(); proceed=threading.Event(); take=a.take
            def pause(payload):
                if payload['chat_id']==P:
                    started.set()
                    if not proceed.wait(10): raise RuntimeError('fixture gate timeout')
                return take(payload)
            with patch.object(a,'take',side_effect=pause):
                g=ex.submit(self.c.dispatch(self.signer,a).run)
                try:
                    self.assertTrue(started.wait(5))
                    release.set()
                    self.assertTrue(f.result(8))
                finally: proceed.set()
                self.assertFalse(g.result(8)['initial_acks_complete'])
        self.assertEqual([p['chat_id'] for p in a.calls],[P])
        self.assertEqual(self.records()['11']['status'],'pending')
        self.assertFalse(self.c.stopped)

    def test_alert_429_does_not_invalidate_exposed_manual_ack(self):
        with self.paused_copy(dict(kind='ack',receipts=[101])) as (t,release,f,ex):
            a=ScriptedTransport({P:[dict(kind='confirmed_rejection',retry_after=30)]})
            self.assertFalse(ex.submit(self.c.dispatch(self.signer,a).run).result(8)['initial_acks_complete'])
        self.assertEqual(self.records()['11']['destination_id'],101)
        self.assertEqual(len(a.calls),1)

    def test_second_manual_and_reopen_denied_during_copy(self):
        with self.paused_copy(dict(kind='ack',receipts=[101])) as (t,release,f,ex):
            with self.assertRaises(LedgerError):
                run_original_manual(self.c,self.signer,t,reviewed=True)
            with self.assertRaises(LedgerError):
                ParallelCoordinator(self.v,self.c.pin,TOKEN,reviewed=True,synthetic_only=True)
            with self.assertRaises(LedgerError):
                self.c.ingest_manual(self.signer,[update(2,12)],reviewed=True)
        self.assertFalse(self.c.stopped)

    def test_confirmation_remains_separate_serial(self):
        t=ManualScript([dict(kind='ack',receipts=[101])])
        self.assertTrue(run_original_manual(self.c,self.signer,t,reviewed=True))
        q=ManualScript([dict(kind='ack',message_id=401)])
        self.assertTrue(run_confirmation(self.c,self.signer,q,reviewed=True))
        self.assertEqual(q.calls[0][0],'sendMessage')
        self.assertEqual(self.records()['11']['destination_id'],101)

    def test_manual_not_started_during_alert(self):
        a=self.alert(); entered=threading.Event(); release=threading.Event(); take=a.take
        def pause(payload):
            entered.set()
            if not release.wait(10): raise RuntimeError('fixture gate timeout')
            return take(payload)
        t=ManualScript([dict(kind='ack',receipts=[101])])
        with patch.object(a,'take',side_effect=pause),ThreadPoolExecutor(1) as ex:
            f=ex.submit(self.c.dispatch(self.signer,a).run)
            try:
                self.assertTrue(entered.wait(5))
                with self.assertRaises(LedgerError):
                    run_original_manual(self.c,self.signer,t,reviewed=True)
                self.assertEqual(t.calls,[])
            finally: release.set()
            self.assertTrue(f.result(8)['initial_acks_complete'])

if __name__=='__main__': unittest.main(verbosity=2)
