"""F.6.4a real PostgreSQL isolated checkpoint evidence tests."""
import os
from pathlib import Path
import secrets
import shutil
import tempfile
import unittest
import psycopg2
from delta_ledger import GENESIS, LedgerError, Pin
from postgres_ledger import PostgresLedger
from postgres_checkpoint import PostgresCheckpoint, SnapshotPin
from session_state import initialize,NAMES
from state_store import save_checkpoint,latest
from tools.postgres_tests import admin,client,KEY

class CheckpointTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.source=self.base/'source'; self.source.mkdir()
        initialize(self.source,123,'-100456')
        save_checkpoint(self.source/'alert_state.json',{'zones':{'BTC-USDT:1h':'long'},'signal_outbox':{'version':1,'next_id':1,'items':[]}})
        self.scope='fixture/'+secrets.token_hex(10)
        self.ledger=PostgresLedger(client,self.scope,KEY,synthetic_only=True)
        self.ledger.bootstrap(admin)
        self.c=PostgresCheckpoint(self.ledger,synthetic_only=True)
    def cmd(self,kind,**kw):
        return dict(kind=kind,epoch=1,token='a'*64,**kw)
    def cycle(self):
        p=self.ledger.append(GENESIS,self.cmd('claim',ttl=60000))
        p=self.ledger.append(p,self.cmd('intent',op='b'*64,payload_sha='c'*64))
        p=self.ledger.append(p,self.cmd('expose',op='b'*64))
        p=self.ledger.append(p,self.cmd('ack',op='b'*64,receipts=[7]))
        return self.ledger.append(p,self.cmd('release',reviewed=True))
    def target(self):
        t=self.base/secrets.token_hex(8); t.mkdir(); return t
    def publish(self,p=GENESIS,previous=None):
        return self.c.publish(self.source,p,previous,reviewed=True)
    def test_loss_of_workspace_and_new_client(self):
        p=self.cycle()
        files={n:(self.source/n).read_bytes() for n in NAMES}
        pin=self.publish(p)
        shutil.rmtree(self.source)
        c=PostgresCheckpoint(PostgresLedger(client,self.scope,KEY,synthetic_only=True),synthetic_only=True)
        target=self.target(); result=c.recover(target,pin,reviewed=True)
        self.assertEqual({n:(target/n).read_bytes() for n in NAMES},files)
        self.assertEqual(result['operations']['b'*64]['receipts'],[7])
        self.assertFalse(result['authorized_to_send'])
        self.assertFalse((target/'.session-started.json').exists())
    def test_process_exit_after_commit(self):
        files={n:(self.source/n).read_bytes() for n in NAMES}
        r,w=os.pipe()
        pid=os.fork()
        if pid==0:
            os.close(r)
            try:
                pin=self.publish()
                os.write(w,pin.digest.encode('ascii'))
                os._exit(0)
            except BaseException: os._exit(1)
        os.close(w)
        with os.fdopen(r,'rb') as stream: sd=stream.read().decode('ascii')
        _,status=os.waitpid(pid,0)
        self.assertEqual(os.waitstatus_to_exitcode(status),0)
        shutil.rmtree(self.source)
        target=self.target(); self.c.recover(target,SnapshotPin(GENESIS,sd),reviewed=True)
        self.assertEqual({n:(target/n).read_bytes() for n in NAMES},files)
    def test_owner_blocks_restore_and_publish(self):
        pin=self.publish()
        p=self.ledger.append(GENESIS,self.cmd('claim',ttl=60000))
        with self.assertRaises(LedgerError): self.publish(p,pin)
        with self.assertRaises(LedgerError): self.c.recover(self.target(),pin,reviewed=True)
    def test_stale_checkpoint_after_clean_cycle(self):
        old=self.publish(); p=self.cycle()
        with self.assertRaises(LedgerError): self.c.recover(self.target(),old,reviewed=True)
        new=self.publish(p,old)
        self.assertFalse(self.c.recover(self.target(),new,reviewed=True)['authorized_to_send'])
    def test_wrong_previous_pin(self):
        old=self.publish(); p=self.cycle()
        with self.assertRaises(LedgerError): self.publish(p)
        with self.assertRaises(LedgerError): self.publish(p,SnapshotPin(GENESIS,'d'*64))
        self.publish(p,old)
    def test_checkpoint_rollback_denied(self):
        old=self.publish(); p=self.cycle()
        shutil.rmtree(self.source); self.source.mkdir()
        initialize(self.source,123,'-100456')
        with self.assertRaises(LedgerError): self.publish(p,old)
    def test_snapshot_tamper(self):
        pin=self.publish()
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('UPDATE f63_candidate.snapshot SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s',(self.scope,))
        finally: db.close()
        with self.assertRaises(LedgerError): self.c.recover(self.target(),pin,reviewed=True)
    def test_rollback_before_commit(self):
        def fault(stage,pin):
            if stage=='before_commit': raise OSError('fixture interruption')
        with self.assertRaises(OSError): self.c.publish(self.source,GENESIS,None,reviewed=True,_fault=fault)
        self.publish()
    def test_lost_response_after_commit(self):
        captured=[]
        def fault(stage,pin):
            if stage=='after_commit': captured.append(pin); raise OSError('fixture lost reply')
        with self.assertRaises(OSError): self.c.publish(self.source,GENESIS,None,reviewed=True,_fault=fault)
        with self.assertRaises(LedgerError): self.publish()
        self.c.recover(self.target(),captured[0],reviewed=True)
    def test_nonempty_target(self):
        pin=self.publish(); target=self.target(); (target/'manual_state.json').write_text('preserve')
        with self.assertRaises(LedgerError): self.c.recover(target,pin,reviewed=True)
        self.assertEqual((target/'manual_state.json').read_text(),'preserve')
    def test_snapshot_immutable_adapter_role(self):
        pin=self.publish()
        for sql in ('DELETE FROM f63_candidate.snapshot WHERE scope=%s','UPDATE f63_candidate.snapshot SET blob=blob WHERE scope=%s'):
            db=client()
            try:
                with db.cursor() as cur:
                    with self.assertRaises(psycopg2.errors.InsufficientPrivilege): cur.execute(sql,(self.scope,))
            finally: db.rollback(); db.close()
        self.c.recover(self.target(),pin,reviewed=True)
    def test_review_and_wrong_pin(self):
        with self.assertRaises(LedgerError): self.c.publish(self.source,GENESIS,None)
        pin=self.publish()
        with self.assertRaises(LedgerError): self.c.recover(self.target(),pin)
        with self.assertRaises(LedgerError): self.c.recover(self.target(),SnapshotPin(GENESIS,'d'*64),reviewed=True)
    def test_duplicate_snapshot(self):
        pin=self.publish()
        with self.assertRaises(LedgerError): self.publish(GENESIS,pin)
        self.c.recover(self.target(),pin,reviewed=True)

if __name__=='__main__': unittest.main(verbosity=2)
