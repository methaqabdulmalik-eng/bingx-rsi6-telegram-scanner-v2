"""Same-server fixture DB fence; actual old adapter and fresh target."""
import json
import unittest
from unittest.mock import patch
from tools import segmented_restore_tests as baseline
from tools.postgres_tests import admin,client
from tools.dynamic_fifo_tests import TOKEN
from delta_ledger import LedgerError
from segmented_fixture_ledger import GlobalPin
from mandatory_witness_fixture import bind
from database_fence_fixture import enable_fence,fence_view,quarantine_transfer

class FenceTests(unittest.TestCase):
    setUp=baseline.RestoreTests.setUp
    tearDown=baseline.RestoreTests.tearDown
    alert=baseline.RestoreTests.alert
    export=baseline.RestoreTests.export
    save=baseline.RestoreTests.save
    path=baseline.RestoreTests.path
    checkpoint=baseline.RestoreTests.checkpoint
    admit=baseline.RestoreTests.admit
    settled=baseline.RestoreTests.settled
    segment=baseline.RestoreTests.segment
    ready=baseline.RestoreTests.ready
    turn=baseline.RestoreTests.turn
    reopen=baseline.RestoreTests.reopen
    guarded=baseline.RestoreTests.guarded
    setup_witness=baseline.RestoreTests.setup_witness
    mandatory=baseline.RestoreTests.mandatory
    args=baseline.RestoreTests.args
    bundle=baseline.RestoreTests.bundle
    target=baseline.RestoreTests.target
    drop_test_db=baseline.RestoreTests.drop_test_db
    restore=baseline.RestoreTests.restore

    def staged(self):
        cp,w,p,v=self.mandatory()
        enable_fence(w,p,v,reviewed=True)
        q,_=self.admit(w,p,1)
        data=self.bundle(w,q,v); t,s=self.target()
        self.restore(data,v,t,s)
        return cp,w,q,v,data,t,s

    def transfer(self,data,v,t,s,**kw):
        return quarantine_transfer(data,v,t,s,*self.args(),reviewed=True,**kw)

    def test_old_source_fenced_and_target_remains_quarantined(self):
        cp,w,p,v,data,t,s=self.staged()
        before=w.fifo_view(p)
        result=self.transfer(data,v,t,s)
        self.assertEqual(result['fence']['epoch'],2)
        self.assertEqual(result['fence']['status'],'quarantined')
        self.assertEqual(result['fence']['target'][0],t.name)
        self.assertFalse(result['authorized_to_activate'])
        with self.assertRaisesRegex(LedgerError,'writer fenced'): self.admit(w,p,2)
        with self.assertRaisesRegex(LedgerError,'writer fenced'): self.turn(w,p)
        z=self.segment(cp); bind(z,p,v,reviewed=True)
        with self.assertRaisesRegex(LedgerError,'writer fenced'): self.admit(z,p,2)
        self.assertEqual(w.fifo_view(p),before)
        self.assertEqual(v.current(),p)
        import psycopg2
        from tools.postgres_tests import SOCKET
        with self.assertRaises(psycopg2.OperationalError):
            psycopg2.connect(host=SOCKET,dbname=t.name,user='f63_adapter',connect_timeout=3)
        print('F75_FENCE_METRICS '+json.dumps(dict(epoch=2,old_source_fenced=True,
               target_quarantined=True,global_revision=p.revision,authorized_to_send=False)),flush=True)

    def test_prepare_without_matching_writer_rejected(self):
        cp,w,p,v=self.mandatory(); enable_fence(w,p,v,reviewed=True)
        q=GlobalPin(p.revision+1,'e'*64)
        for writer in (None,['wrong',123]):
            with self.assertRaisesRegex(LedgerError,'writer fenced'):
                v.prepare(p,q,writer=writer,reviewed=True)
        self.assertEqual(v.current(),p)
        q,_=self.admit(w,p,1); self.assertEqual(v.current(),q)

    def test_pending_witness_blocks_transfer(self):
        cp,w,p,v,data,t,s=self.staged()
        with patch.object(v,'confirm',side_effect=OSError('lost confirm')):
            with self.assertRaises(OSError): self.admit(w,p,2)
        with self.assertRaisesRegex(LedgerError,'pending witness'):
            self.transfer(data,v,t,s)
        self.assertEqual(fence_view(v)['epoch'],1)

    def test_stale_backup_after_source_advance_cannot_transfer(self):
        cp,w,p,v,data,t,s=self.staged()
        q,_=self.admit(w,p,2)
        with self.assertRaises(LedgerError): self.transfer(data,v,t,s)
        self.assertEqual(fence_view(v)['epoch'],1)
        self.assertEqual(v.current(),q)

    def test_lost_transfer_reply_is_not_repeated(self):
        cp,w,p,v,data,t,s=self.staged()
        def fail(stage):
            if stage=='after_commit': raise OSError('lost transfer reply')
        with self.assertRaises(OSError): self.transfer(data,v,t,s,_fault=fail)
        self.assertEqual(fence_view(v)['epoch'],2)
        with self.assertRaisesRegex(LedgerError,'active source fence'):
            self.transfer(data,v,t,s)
        with self.assertRaisesRegex(LedgerError,'writer fenced'): self.admit(w,p,2)

    def test_rollback_before_transfer_preserves_source(self):
        cp,w,p,v,data,t,s=self.staged()
        def fail(stage):
            if stage=='before_commit': raise OSError('transfer rollback')
        with self.assertRaises(OSError): self.transfer(data,v,t,s,_fault=fail)
        self.assertEqual(fence_view(v)['epoch'],1)
        q,_=self.admit(w,p,2)
        self.assertEqual(v.current(),q)

    def test_corrupted_fence_denies_prepare(self):
        cp,w,p,v=self.mandatory(); enable_fence(w,p,v,reviewed=True)
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('UPDATE f75_witness.database_fence SET body=set_byte(body,0,get_byte(body,0)#1) WHERE scope=%s',(self.scope,))
        finally: db.close()
        with self.assertRaisesRegex(LedgerError,'fence authentication'):
            self.admit(w,p,1)
        self.assertEqual(v.current(),p)

if __name__=='__main__': unittest.main(verbosity=2)
