"""F.6.4b atomic active-owner evidence on real isolated PostgreSQL."""
import os
from pathlib import Path
import secrets
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch
import psycopg2
from delta_ledger import GENESIS, LedgerError
from postgres_ledger import PostgresLedger
from postgres_checkpoint import SnapshotPin
from owned_checkpoint_ledger import OwnedCheckpointLedger
from session_state import initialize,NAMES
from state_store import save_checkpoint
from tools.postgres_tests import admin,client,KEY

class OwnedCheckpointTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name); self.source=self.base/'runner'; self.source.mkdir()
        initialize(self.source,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10)
        self.v=OwnedCheckpointLedger(client,self.scope,KEY,synthetic_only=True)
        self.pin=self.v.bootstrap_checkpoint(self.source,admin,reviewed=True)
    def cmd(self,kind,**kw): return dict(kind=kind,epoch=1,token='a'*64,**kw)
    def append(self,p,kind,**kw): return self.v.append_checkpoint(self.source,p,self.cmd(kind,**kw))
    def claim(self,ttl=60000): return self.append(self.pin,'claim',ttl=ttl)
    def intent(self,p): return self.append(p,'intent',op='b'*64,payload_sha='c'*64)
    def expose(self,p): return self.append(p,'expose',op='b'*64)
    def ack(self,p): return self.append(p,'ack',op='b'*64,receipts=[7])
    def target(self):
        t=self.base/secrets.token_hex(8); t.mkdir(); return t
    def recover(self,p): return self.v.recover_evidence(self.target(),p,reviewed=True)
    def test_genesis_and_legacy_refused(self):
        self.assertFalse(self.recover(self.pin)['owner_present'])
        with self.assertRaises(LedgerError): PostgresLedger(client,self.scope,KEY,synthetic_only=True).inspect(GENESIS)
        with self.assertRaises(LedgerError): self.v.bootstrap(admin)
        with self.assertRaises(LedgerError): self.v.append(GENESIS,self.cmd('claim',ttl=60000))
    def test_active_loss_unexposed(self):
        p=self.claim()
        save_checkpoint(self.source/'alert_state.json',{'zones':{'BTC-USDT:1h':'long'}})
        p=self.intent(p)
        files={n:(self.source/n).read_bytes() for n in NAMES}
        shutil.rmtree(self.source)
        fresh=OwnedCheckpointLedger(client,self.scope,KEY,synthetic_only=True)
        target=self.target(); result=fresh.recover_evidence(target,p,reviewed=True)
        self.assertEqual({n:(target/n).read_bytes() for n in NAMES},files)
        self.assertEqual(result['unexposed'],['b'*64])
        self.assertTrue(result['owner_present']); self.assertFalse(result['authorized_to_send'])
        self.assertNotIn('token',result)
    def test_exposed_uncertain_no_resend(self):
        p=self.expose(self.intent(self.claim()))
        result=self.recover(p)
        self.assertEqual(result['uncertain'],['b'*64])
        self.assertFalse(result['authorized_to_send'])
        with self.assertRaises(LedgerError): self.expose(p)
        with self.assertRaises(LedgerError): self.append(p,'release',reviewed=True)
    def test_ack_after_workspace_loss(self):
        p=self.ack(self.expose(self.intent(self.claim())))
        shutil.rmtree(self.source)
        result=self.recover(p)
        self.assertEqual(result['acknowledged'],['b'*64])
        self.assertEqual(result['operations']['b'*64]['receipts'],[7])
        self.assertFalse(result['authorized_to_send'])
    def test_expired_owner_no_takeover(self):
        p=self.claim(1000); time.sleep(1.1)
        result=self.recover(p)
        self.assertTrue(result['lease_expired']); self.assertFalse(result['authorized_to_send'])
        with self.assertRaises(LedgerError):
            self.v.append_checkpoint(self.source,p,dict(kind='claim',epoch=2,token='d'*64,ttl=60000))
    def test_wrong_snapshot_pin_rolls_back(self):
        wrong=SnapshotPin(GENESIS,'d'*64)
        with self.assertRaises(LedgerError): self.append(wrong,'claim',ttl=60000)
        self.assertFalse(self.recover(self.pin)['owner_present'])
    def test_stale_pin(self):
        p=self.claim()
        with self.assertRaises(LedgerError): self.recover(self.pin)
        self.assertTrue(self.recover(p)['owner_present'])
    def test_checkpoint_rollback(self):
        save_checkpoint(self.source/'alert_state.json',{'zones':{'BTC-USDT:1h':'long'}})
        p=self.claim()
        shutil.rmtree(self.source); self.source.mkdir(); initialize(self.source,123,'-100456')
        with self.assertRaises(LedgerError): self.intent(p)
        self.assertEqual(self.recover(p)['operations'],{})
    def test_same_generation_divergence(self):
        from state_store import atomic_write,encoded
        p=self.claim()
        for n in NAMES[:2]: atomic_write(self.source/n,encoded(1,{'zones':{'BTC-USDT:1h':'long'}}))
        with self.assertRaises(LedgerError): self.intent(p)
        self.assertEqual(self.recover(p)['operations'],{})
    def test_snapshot_capacity_atomic_failure(self):
        with patch('owned_checkpoint_ledger.MAX_SNAPSHOT_TOTAL',1):
            with self.assertRaises(LedgerError): self.claim()
        self.assertFalse(self.recover(self.pin)['owner_present'])
    def test_precommit_failure_rolls_back_both(self):
        def fault(stage,p):
            if stage=='before_commit': raise OSError('fixture failure')
        with self.assertRaises(OSError):
            self.v.append_checkpoint(self.source,self.pin,self.cmd('claim',ttl=60000),_fault=fault)
        self.assertFalse(self.recover(self.pin)['owner_present'])
        self.claim()
    def test_lost_reply_after_commit(self):
        captured=[]
        def fault(stage,p):
            if stage=='after_commit': captured.append(p); raise OSError('fixture lost response')
        with self.assertRaises(OSError):
            self.v.append_checkpoint(self.source,self.pin,self.cmd('claim',ttl=60000),_fault=fault)
        with self.assertRaises(LedgerError): self.recover(self.pin)
        self.assertTrue(self.recover(captured[0])['owner_present'])
    def test_actual_process_exit_before_commit(self):
        pid=os.fork()
        if pid==0:
            try:
                def fault(stage,p):
                    if stage=='before_commit': os._exit(0)
                self.v.append_checkpoint(self.source,self.pin,self.cmd('claim',ttl=60000),_fault=fault)
                os._exit(1)
            except BaseException: os._exit(2)
        _,status=os.waitpid(pid,0); self.assertEqual(os.waitstatus_to_exitcode(status),0)
        self.assertFalse(self.recover(self.pin)['owner_present'])
    def test_actual_process_exit_after_commit(self):
        p=self.claim(); r,w=os.pipe(); pid=os.fork()
        if pid==0:
            os.close(r)
            try:
                def fault(stage,pin):
                    if stage=='after_commit':
                        os.write(w,(str(pin.ledger.revision)+' '+pin.ledger.digest+' '+pin.digest).encode('ascii'))
                        os._exit(0)
                self.v.append_checkpoint(self.source,p,self.cmd('intent',op='b'*64,payload_sha='c'*64),_fault=fault)
                os._exit(1)
            except BaseException: os._exit(2)
        os.close(w)
        with os.fdopen(r,'rb') as stream: raw=stream.read().decode('ascii')
        _,status=os.waitpid(pid,0); self.assertEqual(os.waitstatus_to_exitcode(status),0)
        from delta_ledger import Pin
        rev,ld,sd=raw.split(); pin=SnapshotPin(Pin(int(rev),ld),sd)
        shutil.rmtree(self.source)
        self.assertEqual(self.recover(pin)['unexposed'],['b'*64])
    def test_tampered_latest_snapshot(self):
        p=self.claim(); db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('UPDATE f63_candidate.snapshot SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s AND revision=%s',(self.scope,p.ledger.revision))
        finally: db.close()
        with self.assertRaises(LedgerError): self.recover(p)
        with self.assertRaises(LedgerError): self.intent(p)
    def test_no_overwrite(self):
        t=self.target(); (t/'keep').write_text('preserve')
        with self.assertRaises(LedgerError): self.v.recover_evidence(t,self.pin,reviewed=True)
        self.assertEqual((t/'keep').read_text(),'preserve')
    def test_clean_release_preserves_evidence(self):
        p=self.ack(self.expose(self.intent(self.claim())))
        p=self.append(p,'release',reviewed=True)
        r=self.recover(p)
        self.assertFalse(r['owner_present']); self.assertEqual(r['acknowledged'], ['b' * 64])
        self.assertFalse(r['authorized_to_send'])

if __name__=='__main__': unittest.main(verbosity=2)
