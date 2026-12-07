"""F.7b actual PostgreSQL and supervised local fixture retirement."""
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from delta_ledger import LedgerError
from independent_pin_witness import IndependentPinWitness,WitnessedRecovery
from retirement_ledger import RetirementLedger,ReviewedRetirement,signed_registration,encode_termination
from termination_review import FixtureSupervisor
from strict_receipt_ledger import StrictReceiptLedger
from session_state import initialize,NAMES
from state_store import latest,save_checkpoint
from tools.postgres_tests import admin,client,KEY

class RetirementTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name); self.root=self.base/'runner'; self.root.mkdir()
        initialize(self.root,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10)
        self.key=Ed25519PrivateKey.generate()
        self.v=RetirementLedger(client,self.scope,KEY,self.key.public_key(),synthetic_only=True)
        genesis=self.v.bootstrap_checkpoint(self.root,admin,reviewed=True)
        self.w=IndependentPinWitness.create(self.base/'pin.db',self.scope,bytes(reversed(range(32))),genesis,reviewed=True,synthetic_only=True)
        self.c=WitnessedRecovery(self.v,self.w,synthetic_only=True)
        self.r=ReviewedRetirement(self.c,synthetic_only=True)
        self.s=self.supervisor(1)
    def supervisor(self,epoch,key=None):
        p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])
        self.addCleanup(self.stop,p)
        return FixtureSupervisor(p,self.scope,epoch,key or self.key,synthetic_only=True)
    def stop(self,p):
        if p.poll() is None: p.terminate()
        try: p.wait(timeout=5)
        except subprocess.TimeoutExpired: p.kill(); p.wait(timeout=5)
    def claim(self,s=None,token='a'*64,ttl=1000,root=None):
        s=s or self.s
        registration=signed_registration(s,self.w.current(),token,ttl)
        return self.c.append(root or self.root,dict(kind='claim',epoch=s.epoch,token=token,ttl=ttl,registration=registration))
    def receipt(self,s=None,expire=True):
        s=s or self.s
        self.stop(s.process)
        receipt=s.attest(self.w.current())
        if expire: time.sleep(1.1)
        return receipt
    def recover(self):
        t=self.base/secrets.token_hex(8); t.mkdir()
        return t,self.c.recover(t,reviewed=True)
    def test_retire_and_claim_new_epoch(self):
        self.claim(); receipt=self.receipt()
        old={n:(self.root/n).read_bytes() for n in NAMES}
        p=self.r.retire(receipt,reviewed=True)
        self.assertFalse(self.v.inspect(p.ledger)['owner'])
        target,evidence=self.recover()
        self.assertEqual({n:(target/n).read_bytes() for n in NAMES},old)
        self.assertFalse(evidence['authorized_to_send'])
        new=self.claim(self.supervisor(2),token='b'*64,ttl=60000,root=target)
        self.assertEqual(self.v.inspect(new.ledger)['epoch'],2)
        with self.assertRaises(LedgerError):
            self.c.append(target,dict(kind='renew',epoch=2,token='a'*64,ttl=60000))
    def test_unregistered_claim(self):
        with self.assertRaises(LedgerError):
            self.c.append(self.root,dict(kind='claim',epoch=1,token='a'*64,ttl=60000))
    def test_wrong_signer_claim(self):
        with self.assertRaises(LedgerError): self.claim(self.supervisor(1,Ed25519PrivateKey.generate()))
    def test_live_process_no_receipt(self):
        p=self.claim()
        with self.assertRaises(LedgerError): self.s.attest(p)
    def test_no_early_retire(self):
        p=self.claim(ttl=60000); receipt=self.receipt(expire=False)
        with self.assertRaises(LedgerError): self.r.retire(receipt,reviewed=True)
        self.assertEqual(self.w.current(),p)
    def test_review_required(self):
        self.claim(); receipt=self.receipt()
        with self.assertRaises(LedgerError): self.r.retire(receipt)
    def test_wrong_runner(self):
        p=self.claim(); other=self.supervisor(1); receipt=self.receipt(other)
        with self.assertRaises(LedgerError): self.r.retire(receipt,reviewed=True)
        self.assertEqual(self.w.current(),p)
    def test_stale_receipt(self):
        self.claim(ttl=60000); receipt=self.receipt(expire=False)
        self.c.append(self.root,dict(kind='renew',epoch=1,token='a'*64,ttl=60000))
        with self.assertRaises(LedgerError): self.r.retire(receipt,reviewed=True)
    def test_receipt_not_reusable(self):
        self.claim(); receipt=self.receipt(); self.r.retire(receipt,reviewed=True)
        with self.assertRaises(LedgerError): self.r.retire(receipt,reviewed=True)
    def test_reused_token_refused(self):
        self.claim(); self.r.retire(self.receipt(),reviewed=True)
        target,_=self.recover()
        with self.assertRaises(LedgerError): self.claim(self.supervisor(2),root=target)
    def test_dirty_checkpoint_blocks_retirement(self):
        self.claim(ttl=60000)
        st=latest(self.root/'manual_state.json')[1]
        st['manual']['records']['9']=dict(message_id=9,album='',ready_at=0,attempts=1,status='in_flight')
        save_checkpoint(self.root/'manual_state.json',st)
        p=self.c.append(self.root,dict(kind='renew',epoch=1,token='a'*64,ttl=1000))
        receipt=self.receipt()
        with self.assertRaises(LedgerError): self.r.retire(receipt,reviewed=True)
        self.assertEqual(self.w.current(),p)
    def test_mutated_checkpoint_at_retire_refused(self):
        p=self.claim(); receipt=self.receipt()
        save_checkpoint(self.root/'alert_state.json',{'zones':{'BTC-USDT|1h':'long'}})
        with self.assertRaises(LedgerError):
            self.c.append(self.root,dict(kind='retire',epoch=1,reviewed=True,termination=encode_termination(receipt)))
        self.assertEqual(self.w.current(),p)
    def test_lost_commit_response(self):
        self.claim(); receipt=self.receipt()
        def fault(stage,pin):
            if stage=='after_commit': raise OSError('lost fixture reply')
        with self.assertRaises(OSError): self.r.retire(receipt,reviewed=True,_fault=fault)
        with self.assertRaises(LedgerError): self.w.current()
        p=self.c.reconcile_committed(reviewed=True)
        self.assertFalse(self.v.inspect(p.ledger)['owner'])
    def test_precommit_failure_stays_blocked(self):
        p=self.claim(); receipt=self.receipt()
        def fault(stage,pin):
            if stage=='before_commit': raise OSError('fixture interruption')
        with self.assertRaises(OSError): self.r.retire(receipt,reviewed=True,_fault=fault)
        self.assertTrue(self.v.inspect(p.ledger)['owner'])
        with self.assertRaises(LedgerError): self.w.current()
        with self.assertRaises(LedgerError): self.c.reconcile_committed(reviewed=True)
    def test_legacy_and_wrong_supervisor_rejected(self):
        p=self.claim()
        with self.assertRaises(LedgerError): StrictReceiptLedger(client,self.scope,KEY,synthetic_only=True).inspect(p.ledger)
        with self.assertRaises(LedgerError):
            RetirementLedger(client,self.scope,KEY,Ed25519PrivateKey.generate().public_key(),synthetic_only=True).inspect(p.ledger)

if __name__=='__main__': unittest.main(verbosity=2)
