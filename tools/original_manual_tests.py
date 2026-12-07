"""Real PG, actual ManualPublisher.run_one, finite synthetic responses."""
from concurrent.futures import ThreadPoolExecutor
import threading
import unittest
from unittest.mock import patch
from tools import manual_confirmation_tests as baseline
from tools.manual_admission_tests import update
from tools.admission_tests import observation
from tools.dynamic_fifo_tests import P,V,TOKEN
from delta_ledger import LedgerError
from manual_copy_fixture import ManualScript,run_manual_copy
from manual_confirmation_fixture import run_confirmation
from original_manual_fixture import run_original_manual
from manual_publisher import ManualPublisher

class OriginalPublisherTests(unittest.TestCase):
    setUp=baseline.ConfirmationTests.setUp
    tearDown=baseline.ConfirmationTests.tearDown
    records=baseline.ConfirmationTests.records
    copies=baseline.ConfirmationTests.copies
    confirmations=baseline.ConfirmationTests.confirmations

    def run_copy(self,outcome):
        t=ManualScript([outcome])
        self.assertTrue(run_original_manual(self.c,self.signer,t,reviewed=True))
        return t

    def test_original_run_one_and_confirmation_separate(self):
        original=ManualPublisher.run_one
        invoked=[]
        def observe(pub):
            invoked.append(True)
            return original(pub)
        with patch.object(ManualPublisher,'run_one',observe):
            t=self.run_copy(dict(kind='ack',receipts=[101]))
        self.assertEqual(invoked,[True])
        self.assertEqual(t.calls,[('copyMessage',dict(chat_id=V,from_chat_id=123,message_id=11))])
        self.assertEqual(self.records()['11']['destination_id'],101)
        self.assertEqual(self.confirmations()['confirmations'],{})
        self.assertFalse(run_original_manual(self.c,self.signer,t,reviewed=True))
        conf=ManualScript([dict(kind='ack',message_id=301)])
        self.assertTrue(run_confirmation(self.c,self.signer,conf,reviewed=True))
        self.assertEqual(len(t.calls),1)

    def test_original_partial_album(self):
        self.c.ingest_manual(self.signer,[update(2,21,album='a'),update(3,22,album='a')],reviewed=True)
        self.run_copy(dict(kind='ack',receipts=[101]))
        now=self.records()['21']['ready_at']
        with patch.object(self.v,'_now',return_value=int(now*1000)+10):
            t=self.run_copy(dict(kind='unknown',receipts=[201]))
            self.assertFalse(run_original_manual(self.c,self.signer,t,reviewed=True))
        self.assertEqual(t.calls,[('copyMessages',dict(chat_id=V,from_chat_id=123,message_ids=[21,22]))])
        for k in ('21','22'):
            self.assertEqual(self.records()[k]['status'],'uncertain')
            self.assertEqual(self.records()[k]['partial_receipts'],[201])
            self.assertNotIn('destination_id',self.records()[k])

    def test_original_429_retry(self):
        t=self.run_copy(dict(kind='rate_limited',retry_after=1))
        self.assertEqual(self.records()['11']['status'],'pending')
        self.assertFalse(run_original_manual(self.c,self.signer,t,reviewed=True))
        ready=self.records()['11']['ready_at']
        with patch.object(self.v,'_now',return_value=int(ready*1000)+10):
            self.run_copy(dict(kind='ack',receipts=[101]))
        self.assertEqual(self.records()['11']['attempts'],2)

    def test_original_unknown_and_rejection(self):
        self.c.ingest_manual(self.signer,[update(2,12)],reviewed=True)
        self.run_copy(dict(kind='unknown',receipts=[]))
        self.run_copy(dict(kind='rejected'))
        self.assertEqual(self.records()['11']['status'],'uncertain')
        self.assertEqual(self.records()['12']['status'],'failed')

    def test_original_intent_failure_before_transport(self):
        t=ManualScript([dict(kind='ack',receipts=[101])])
        with patch.object(self.v,'append',side_effect=OSError('fixture write failure')):
            with self.assertRaises(OSError): run_original_manual(self.c,self.signer,t,reviewed=True)
        self.assertEqual(t.calls,[])
        self.assertTrue(self.c.stopped)
        self.assertEqual(self.records()['11']['status'],'pending')

    def test_original_outcome_failure_not_swallowed_by_legacy(self):
        t=ManualScript([dict(kind='ack',receipts=[101])])
        append=self.v.append
        def write(pin,cmd,**kw):
            if cmd.get('action')=='manual_copy' and cmd.get('phase')=='ack':
                raise OSError('fixture outcome failure')
            return append(pin,cmd,**kw)
        with patch.object(self.v,'append',side_effect=write):
            with self.assertRaises(LedgerError): run_original_manual(self.c,self.signer,t,reviewed=True)
        self.assertTrue(self.c.stopped)
        self.assertEqual(len(t.calls),1)
        self.assertEqual(self.records()['11']['status'],'in_flight')
        self.assertIsNotNone(self.copies()['active'])

    def test_alert_admission_during_manual_transport(self):
        t=ManualScript([dict(kind='ack',receipts=[101])])
        entered=threading.Event(); release=threading.Event()
        take=t.take
        def pause(method,payload):
            entered.set()
            if not release.wait(timeout=10): raise RuntimeError('fixture gate timeout')
            return take(method,payload)
        with patch.object(t,'take',side_effect=pause),ThreadPoolExecutor(2) as ex:
            future=ex.submit(run_original_manual,self.c,self.signer,t,reviewed=True)
            try:
                self.assertTrue(entered.wait(timeout=5))
                admission=ex.submit(self.c.admit,'a'*64,observation('A-USDT'))
                self.assertEqual(admission.result(timeout=5),1)
                with self.assertRaises(LedgerError): self.c.advance()
                with self.assertRaises(LedgerError): self.c.ingest_manual(self.signer,[update(2,12)],reviewed=True)
            finally:
                release.set()
            self.assertTrue(future.result(timeout=10))
        self.assertEqual(len(t.calls),1)
        self.assertEqual(self.records()['11']['destination_id'],101)
        self.assertNotIn('12',self.records())
        self.assertEqual(self.v.fifo_view(self.c.pin)['queue']['items'][0]['id'],1)

    def test_wrong_legacy_checkpoint_rejected_before_send(self):
        t=ManualScript([dict(kind='ack',receipts=[101])])
        def wrong(pub):
            state=pub.checkpoint.load()
            state['manual']['records']['11']['attempts']=4
            pub.commit(state)
            return True
        with patch.object(ManualPublisher,'run_one',wrong):
            with self.assertRaises(LedgerError): run_original_manual(self.c,self.signer,t,reviewed=True)
        self.assertEqual(t.calls,[])
        self.assertEqual(self.records()['11']['status'],'pending')

    def test_wrong_legacy_copy_payload_never_exposed(self):
        t=ManualScript([dict(kind='ack',receipts=[101])])
        def wrong(pub):
            state=pub.checkpoint.load()
            state['manual']['records']['11'].update(status='in_flight',attempts=1)
            pub.commit(state)
            pub.api('copyMessage',dict(chat_id=V,from_chat_id=123,message_id=999))
        with patch.object(ManualPublisher,'run_one',wrong):
            with self.assertRaises(LedgerError): run_original_manual(self.c,self.signer,t,reviewed=True)
        self.assertEqual(t.calls,[])
        self.assertEqual(next(iter(self.copies()['copies'].values()))['phase'],'intent')

if __name__=='__main__': unittest.main(verbosity=2)
