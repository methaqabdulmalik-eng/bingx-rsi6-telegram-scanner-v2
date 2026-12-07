"""Isolated real PG copy tests."""
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools import dynamic_fifo_tests as baseline
from tools.manual_admission_tests import update
from tools.dynamic_fifo_tests import P,V,TOKEN
from tools.admission_tests import observation
from tools.postgres_tests import client,KEY
from delta_ledger import LedgerError
from manual_copy_ledger import ManualCopyLedger
from manual_copy_fixture import ManualScript,run_manual_copy
from attempt_dispatch_fixture import ScriptedTransport

class ManualCopyTests(unittest.TestCase):
    def setUp(self):
        self.reviewer=Ed25519PrivateKey.generate()
        def factory(connect,scope,key,pub,**kw):
            return ManualCopyLedger(connect,scope,key,pub,self.reviewer.public_key(),**kw)
        with patch.object(baseline,'DynamicFifoLedger',side_effect=factory):
            baseline.DynamicTests.setUp(self)
        self.c=self.coord()
    def tearDown(self): baseline.DynamicTests.tearDown(self)
    coord=baseline.DynamicTests.coord
    view=baseline.DynamicTests.view
    def ingest(self,updates):
        return self.c.ingest_manual(self.signer,updates,reviewed=True)
    def run_copy(self,outcome):
        script=ManualScript([outcome])
        self.assertTrue(run_manual_copy(self.c,self.signer,script,reviewed=True))
        return script
    def records(self):
        return self.v.manual_view(self.c.pin)['state']['manual']['records']
    def test_single_copy_and_no_repeat(self):
        self.ingest([update(1,11)])
        t=self.run_copy(dict(kind='ack',receipts=[101]))
        self.assertEqual(t.calls,[('copyMessage',dict(chat_id=V,from_chat_id=123,message_id=11))])
        self.assertEqual(self.records()['11']['destination_id'],101)
        self.assertFalse(run_manual_copy(self.c,self.signer,t,reviewed=True))
    def test_album_exact_ack(self):
        self.ingest([update(1,11,album='a'),update(2,12,album='a')])
        now=self.v.manual_view(self.c.pin)['state']['manual']['records']['11']['ready_at']
        with patch.object(self.v,'_now',return_value=int(now*1000)+10):
            t=self.run_copy(dict(kind='ack',receipts=[101,102]))
        self.assertEqual(t.calls[0][0],'copyMessages')
        self.assertEqual(t.calls[0][1]['message_ids'],[11,12])
        self.assertEqual(self.records()['12']['destination_id'],102)
    def test_partial_album_no_retry(self):
        self.ingest([update(1,11,album='a'),update(2,12,album='a')])
        now=self.records()['11']['ready_at']
        with patch.object(self.v,'_now',return_value=int(now*1000)+10):
            t=self.run_copy(dict(kind='unknown',receipts=[101]))
            self.assertFalse(run_manual_copy(self.c,self.signer,t,reviewed=True))
        self.assertTrue(all(r['status']=='uncertain' and 'destination_id' not in r for r in self.records().values()))
    def test_429_shared_and_retry(self):
        self.ingest([update(1,11)])
        t=self.run_copy(dict(kind='rate_limited',retry_after=1))
        self.assertEqual(self.records()['11']['status'],'pending')
        self.assertFalse(run_manual_copy(self.c,self.signer,t,reviewed=True))
        ready=self.records()['11']['ready_at']
        with patch.object(self.v,'_now',return_value=int(ready*1000)+10):
            self.run_copy(dict(kind='ack',receipts=[101]))
        self.assertEqual(self.records()['11']['attempts'],2)
    def test_unknown_and_permanent_rejection(self):
        self.ingest([update(1,11),update(2,12)])
        self.run_copy(dict(kind='unknown',receipts=[]))
        self.run_copy(dict(kind='rejected'))
        self.assertEqual(self.records()['11']['status'],'uncertain')
        self.assertEqual(self.records()['12']['status'],'failed')
    def test_reused_manual_target_blocks_alert(self):
        self.ingest([update(1,11)])
        self.run_copy(dict(kind='ack',receipts=[202]))
        self.c.admit('a'*64,observation('A-USDT')); self.c.advance()
        t=ScriptedTransport({P:[dict(kind='ack',message_id=101)],V:[dict(kind='ack',message_id=202)]})
        with self.assertRaises(LedgerError): self.c.dispatch(self.signer,t).run()
        self.assertTrue(self.c.stopped)
    def test_reused_alert_target_blocks_copy(self):
        self.c.admit('a'*64,observation('A-USDT')); self.c.advance()
        t=ScriptedTransport({P:[dict(kind='ack',message_id=101)],V:[dict(kind='ack',message_id=202)]})
        self.assertTrue(self.c.dispatch(self.signer,t).run()['initial_acks_complete'])
        self.c.settle()
        self.ingest([update(1,11)])
        with self.assertRaises(LedgerError): self.run_copy(dict(kind='ack',receipts=[202]))
        self.assertTrue(self.c.stopped)
    def test_storage_failure_after_exposure_not_reissued(self):
        self.ingest([update(1,11)])
        orig=self.v.append
        def append(pin,cmd,**kw):
            if cmd.get('phase')=='ack': raise OSError('fixture outcome write failed')
            return orig(pin,cmd,**kw)
        t=ManualScript([dict(kind='ack',receipts=[101])])
        with patch.object(self.v,'append',side_effect=append):
            with self.assertRaises(OSError): run_manual_copy(self.c,self.signer,t,reviewed=True)
        self.assertTrue(self.c.stopped)
        self.assertEqual(len(t.calls),1)
        self.assertEqual(self.records()['11']['status'],'in_flight')
        self.assertIsNotNone(self.v.copy_view(self.c.pin)['active'])
    def test_reopen_preserves_receipts(self):
        self.ingest([update(1,11)])
        self.run_copy(dict(kind='ack',receipts=[101]))
        v=ManualCopyLedger(client,self.scope,KEY,self.signer.public_key(),self.reviewer.public_key(),synthetic_only=True)
        self.assertEqual(v.copy_view(self.c.pin),self.v.copy_view(self.c.pin))
        self.assertFalse(v.copy_view(self.c.pin)['authorized_to_send'])

if __name__=='__main__': unittest.main(verbosity=2)
