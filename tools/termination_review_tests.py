"""F.7a actual child process and real PostgreSQL/witness review tests."""
import dataclasses
from datetime import datetime,timezone
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from delta_ledger import LedgerError
from delivery_state import new_record
from operation_identity import alert_text,episode,operation_id
from strict_receipt_ledger import StrictReceiptLedger
from independent_pin_witness import IndependentPinWitness,WitnessedRecovery
from termination_review import FixtureSupervisor,RecoveryReviewGate,TerminationReceipt
from session_state import initialize
from state_store import latest,save_checkpoint
from tools.postgres_tests import admin,client,KEY

class TerminationReviewTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name); self.root=self.base/'runner'; self.root.mkdir()
        initialize(self.root,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10)
        self.ledger=StrictReceiptLedger(client,self.scope,KEY,synthetic_only=True)
        genesis=self.ledger.bootstrap_checkpoint(self.root,admin,reviewed=True)
        self.witness=IndependentPinWitness.create(self.base/'witness.db',self.scope,bytes(reversed(range(32))),genesis,reviewed=True,synthetic_only=True)
        self.coordinator=WitnessedRecovery(self.ledger,self.witness,synthetic_only=True)
        self.process=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])
        self.addCleanup(self.stop)
        self.key=Ed25519PrivateKey.generate()
        self.supervisor=FixtureSupervisor(self.process,self.scope,1,self.key,synthetic_only=True)
        self.gate=RecoveryReviewGate(self.coordinator,self.key.public_key(),self.supervisor.runner_id,1,synthetic_only=True)
    def stop(self):
        if self.process.poll() is None: self.process.terminate()
        try: self.process.wait(timeout=5)
        except subprocess.TimeoutExpired: self.process.kill(); self.process.wait(timeout=5)
    def add(self,kind,**kw):
        return self.coordinator.append(self.root,dict(kind=kind,epoch=1,token='a'*64,**kw))
    def claim(self,ttl=1000): return self.add('claim',ttl=ttl)
    def expire(self): time.sleep(1.1)
    def receipt(self,pin): self.stop(); return self.supervisor.attest(pin)
    def intent(self):
        f=dict(symbol='A-USDT',timeframe='1h',direction='LONG',price='12.3',rsi=4,
               detected_at=datetime.now(timezone.utc),detected_monotonic=time.monotonic(),volume_text='N/A',candle_time=0,candle_status='Live')
        r=new_record('long',f,['123','-100456']); r['destinations']['123']['status']='in_flight'
        st=latest(self.root/'alert_state.json')[1]; st['deliveries']={'A-USDT|1h':r}; save_checkpoint(self.root/'alert_state.json',st)
        ident=dict(kind='alert',episode=episode(r),key='A-USDT|1h',destination='123')
        self.add('intent',stream='alert',method='sendMessage',identity=ident,payload=dict(chat_id='123',text=alert_text(r),parse_mode='HTML'))
        return operation_id(self.scope,ident)
    def test_alive_process_cannot_attest(self):
        p=self.claim()
        with self.assertRaises(LedgerError): self.supervisor.attest(p)
    def test_expired_terminated_owner_review_only(self):
        p=self.claim(); receipt=self.receipt(p); self.expire()
        result=self.gate.review(receipt,reviewed=True)
        self.assertTrue(result['eligible_for_reviewed_retirement'])
        self.assertFalse(result['authorized_to_send']); self.assertFalse(result['ownership_transferred'])
        self.assertEqual(self.witness.current(),p)
        self.assertTrue(self.ledger.inspect(p.ledger)['owner'])
    def test_not_expired(self):
        p=self.claim(60000); receipt=self.receipt(p)
        with self.assertRaises(LedgerError): self.gate.review(receipt,reviewed=True)
    def test_review_required(self):
        p=self.claim(); receipt=self.receipt(p)
        with self.assertRaises(LedgerError): self.gate.review(receipt)
    def test_wrong_signer(self):
        p=self.claim(); receipt=self.receipt(p)
        g=RecoveryReviewGate(self.coordinator,Ed25519PrivateKey.generate().public_key(),self.supervisor.runner_id,1,synthetic_only=True)
        with self.assertRaises(LedgerError): g.review(receipt,reviewed=True)
    def test_tampered_receipt(self):
        p=self.claim(); receipt=self.receipt(p)
        with self.assertRaises(LedgerError):
            self.gate.review(dataclasses.replace(receipt,body=receipt.body+b' '),reviewed=True)
    def test_wrong_runner_binding(self):
        p=self.claim(); receipt=self.receipt(p)
        g=RecoveryReviewGate(self.coordinator,self.key.public_key(),'b'*64,1,synthetic_only=True)
        with self.assertRaises(LedgerError): g.review(receipt,reviewed=True)
    def test_wrong_epoch_binding(self):
        p=self.claim(); receipt=self.receipt(p)
        g=RecoveryReviewGate(self.coordinator,self.key.public_key(),self.supervisor.runner_id,2,synthetic_only=True)
        with self.assertRaises(LedgerError): g.review(receipt,reviewed=True)
    def test_stale_pin(self):
        p=self.claim(60000); receipt=self.receipt(p)
        self.add('renew',ttl=60000)
        with self.assertRaises(LedgerError): self.gate.review(receipt,reviewed=True)
    def test_one_attestation(self):
        p=self.claim(); self.receipt(p)
        with self.assertRaises(LedgerError): self.supervisor.attest(p)
    def test_unexposed_blocks(self):
        self.claim(60000); self.intent(); p=self.add('renew',ttl=1000)
        receipt=self.receipt(p); self.expire()
        with self.assertRaises(LedgerError): self.gate.review(receipt,reviewed=True)
    def test_exposed_blocks(self):
        self.claim(60000); op=self.intent(); self.add('expose',op=op); p=self.add('renew',ttl=1000)
        receipt=self.receipt(p); self.expire()
        with self.assertRaises(LedgerError): self.gate.review(receipt,reviewed=True)
    def test_ack_preserved(self):
        self.claim(60000); op=self.intent(); self.add('expose',op=op)
        st=latest(self.root/'alert_state.json')[1]; st['deliveries']['A-USDT|1h']['destinations']['123']=dict(status='acknowledged',message_id=7)
        save_checkpoint(self.root/'alert_state.json',st)
        self.add('ack',op=op,receipts=[7],response=dict(message_id=7,chat=dict(id=123)))
        p=self.add('renew',ttl=1000); receipt=self.receipt(p); self.expire()
        result=self.gate.review(receipt,reviewed=True)
        self.assertEqual(result['acknowledged'],(op,))
        self.assertFalse(result['authorized_to_send'])
    def test_pending_witness_blocks(self):
        p=self.claim(60000); receipt=self.receipt(p)
        def fault(stage,pin):
            if stage=='before_commit': raise OSError('fixture interruption')
        with self.assertRaises(OSError):
            self.coordinator.append(self.root,dict(kind='renew',epoch=1,token='a'*64,ttl=60000),_fault=fault)
        with self.assertRaises(LedgerError): self.gate.review(receipt,reviewed=True)
    def test_clean_release_not_retirement(self):
        self.claim(60000); p=self.add('release',reviewed=True); receipt=self.receipt(p)
        with self.assertRaises(LedgerError): self.gate.review(receipt,reviewed=True)

if __name__=='__main__': unittest.main(verbosity=2)
