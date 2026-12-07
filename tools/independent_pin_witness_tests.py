"""F.6.4c.1 actual PostgreSQL plus separately persisted SQLite witness."""
from pathlib import Path
import secrets
import shutil
import sqlite3
import tempfile
import unittest
from delta_ledger import LedgerError
from postgres_checkpoint import SnapshotPin
from owned_checkpoint_ledger import OwnedCheckpointLedger
from independent_pin_witness import IndependentPinWitness,WitnessedRecovery
from session_state import initialize,NAMES
from tools.postgres_tests import admin,client,KEY

WKEY=bytes(reversed(range(32)))

class WitnessTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name); self.source=self.base/'runner'; self.source.mkdir()
        self.independent=self.base/'witness'; self.independent.mkdir()
        initialize(self.source,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10)
        self.v=OwnedCheckpointLedger(client,self.scope,KEY,synthetic_only=True)
        self.genesis=self.v.bootstrap_checkpoint(self.source,admin,reviewed=True)
        self.path=self.independent/'pin.db'
        self.w=IndependentPinWitness.create(self.path,self.scope,WKEY,self.genesis,reviewed=True,synthetic_only=True)
        self.c=WitnessedRecovery(self.v,self.w,synthetic_only=True)
    def cmd(self,kind,**kw): return dict(kind=kind,epoch=1,token='a'*64,**kw)
    def claim(self,**kw): return self.c.append(self.source,self.cmd('claim',ttl=60000),**kw)
    def target(self):
        t=self.base/secrets.token_hex(8); t.mkdir(); return t
    def test_normal_commit_and_reopen(self):
        pin=self.claim()
        w=IndependentPinWitness(self.path,self.scope,WKEY,synthetic_only=True)
        self.assertEqual(w.current(),pin)
        self.assertEqual(w.evidence(),(pin,None))
    def test_workspace_loss(self):
        self.claim()
        self.c.append(self.source,self.cmd('intent',op='b'*64,payload_sha='c'*64))
        files={n:(self.source/n).read_bytes() for n in NAMES}
        shutil.rmtree(self.source)
        w=IndependentPinWitness(self.path,self.scope,WKEY,synthetic_only=True)
        c=WitnessedRecovery(OwnedCheckpointLedger(client,self.scope,KEY,synthetic_only=True),w,synthetic_only=True)
        t=self.target(); result=c.recover(t,reviewed=True)
        self.assertEqual({n:(t/n).read_bytes() for n in NAMES},files)
        self.assertEqual(result['unexposed'],['b'*64]); self.assertFalse(result['authorized_to_send'])
    def test_precommit_failure_blocks_old(self):
        def fault(stage,pin):
            if stage=='before_commit': raise OSError('fixture interruption')
        with self.assertRaises(OSError): self.claim(_fault=fault)
        self.assertEqual(self.w.evidence()[0],self.genesis)
        self.assertIsNotNone(self.w.evidence()[1])
        with self.assertRaises(LedgerError): self.w.current()
        with self.assertRaises(LedgerError): self.c.recover(self.target(),reviewed=True)
        with self.assertRaises(LedgerError): self.c.reconcile_committed(reviewed=True)
        with self.assertRaises(LedgerError): self.claim()
    def test_lost_reply_after_commit(self):
        def fault(stage,pin):
            if stage=='after_commit': raise OSError('fixture lost response')
        with self.assertRaises(OSError): self.claim(_fault=fault)
        with self.assertRaises(LedgerError): self.w.current()
        with self.assertRaises(LedgerError): self.c.reconcile_committed()
        pin=self.c.reconcile_committed(reviewed=True)
        self.assertEqual(self.w.current(),pin)
        self.assertFalse(self.c.recover(self.target(),reviewed=True)['authorized_to_send'])
    def test_stale_prepare(self):
        pin=self.claim()
        with self.assertRaises(LedgerError): self.w.prepare(self.genesis,pin)
    def test_confirm_without_pending(self):
        pin=self.claim()
        with self.assertRaises(LedgerError): self.w.confirm_committed(pin,verified=True)
    def test_unverified_confirm(self):
        with self.assertRaises(LedgerError): self.w.confirm_committed(self.genesis)
    def test_wrong_key_and_scope(self):
        for scope,key in ((self.scope,bytes(32)),('fixture/wrong',WKEY)):
            with self.assertRaises(LedgerError):
                IndependentPinWitness(self.path,scope,key,synthetic_only=True).current()
    def test_tampered_witness(self):
        db=sqlite3.connect(self.path)
        try:
            db.execute("UPDATE witness SET body=?",(b'bad',)); db.commit()
        finally: db.close()
        with self.assertRaises(LedgerError): self.c.recover(self.target(),reviewed=True)
    def test_no_recreate(self):
        with self.assertRaises(FileExistsError):
            IndependentPinWitness.create(self.path,self.scope,WKEY,self.genesis,reviewed=True,synthetic_only=True)
    def test_rollback_provider_rejected(self):
        pin=self.claim()
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('DELETE FROM f63_candidate.snapshot WHERE scope=%s AND revision>0',(self.scope,))
                    cur.execute('DELETE FROM f63_candidate.event WHERE scope=%s',(self.scope,))
                    cur.execute('UPDATE f63_candidate.head SET revision=0,digest=%s WHERE scope=%s',(self.genesis.ledger.digest,self.scope))
        finally: db.close()
        self.assertEqual(self.w.current(),pin)
        with self.assertRaises(LedgerError): self.c.recover(self.target(),reviewed=True)
    def test_witness_outside_workspace(self):
        path=self.source/'pin.db'
        w=IndependentPinWitness.create(path,self.scope,WKEY,self.genesis,reviewed=True,synthetic_only=True)
        c=WitnessedRecovery(self.v,w,synthetic_only=True)
        with self.assertRaises(LedgerError): c.append(self.source,self.cmd('claim',ttl=60000))
    def test_bypassed_ledger_write_detected(self):
        self.v.append_checkpoint(self.source,self.genesis,self.cmd('claim',ttl=60000))
        with self.assertRaises(LedgerError): self.c.recover(self.target(),reviewed=True)
        with self.assertRaises(LedgerError): self.claim()

if __name__=='__main__': unittest.main(verbosity=2)
