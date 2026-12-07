import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from delta_ledger import DeltaLedger, LedgerError, GENESIS, Pin, sha

TOKEN='a'*64; OTHER='b'*64; OP='c'*64; PAYLOAD='d'*64

class LedgerTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup)
        self.path=Path(t.name)/'outside-runner.db'; self.now=10000
        self.key=bytes(range(32)); self.scope='test/f63a'
        self.l=DeltaLedger.create(self.path,self.scope,self.key,clock=lambda:self.now,synthetic_only=True)
    def cmd(self,kind,**kw): return dict(kind=kind,epoch=1,token=TOKEN,**kw)
    def claim(self): return self.l.append(GENESIS,self.cmd('claim',ttl=1000))
    def intent(self,p): return self.l.append(p,self.cmd('intent',op=OP,payload_sha=PAYLOAD))
    def expose(self,p): return self.l.append(p,self.cmd('expose',op=OP))
    def ack(self,p): return self.l.append(p,self.cmd('ack',op=OP,receipts=[123]))
    def client(self,**kw): return DeltaLedger(self.path,self.scope,self.key,clock=lambda:self.now,synthetic_only=True,**kw)
    def test_roundtrip(self):
        p=self.ack(self.expose(self.intent(self.claim())))
        self.assertEqual(self.client().inspect(p)['operations'][OP]['receipts'],[123])
    def test_no_reset(self):
        with self.assertRaises(FileExistsError): DeltaLedger.create(self.path,self.scope,self.key,clock=lambda:self.now,synthetic_only=True)
    def test_stale_pin(self):
        p=self.claim()
        with self.assertRaises(LedgerError): self.l.inspect(GENESIS)
        self.assertTrue(self.l.inspect(p)['owner'])
    def test_duplicate_intent(self):
        p=self.intent(self.claim())
        with self.assertRaises(LedgerError): self.intent(p)
    def test_duplicate_expose(self):
        p=self.expose(self.intent(self.claim()))
        with self.assertRaises(LedgerError): self.expose(p)
    def test_ack_before_expose(self):
        p=self.intent(self.claim())
        with self.assertRaises(LedgerError): self.ack(p)
    def test_late_ack(self):
        p=self.expose(self.intent(self.claim())); self.now=11001
        self.assertEqual(self.l.inspect(self.ack(p))['operations'][OP]['status'],'ack')
    def test_expired_owner_no_takeover(self):
        p=self.claim(); self.now=11000
        with self.assertRaises(LedgerError): self.intent(p)
        with self.assertRaises(LedgerError): self.l.append(p,dict(kind='claim',epoch=2,token=OTHER,ttl=1000))
    def test_wrong_owner(self):
        p=self.claim()
        with self.assertRaises(LedgerError): self.l.append(p,dict(kind='intent',epoch=1,token=OTHER,op=OP,payload_sha=PAYLOAD))
    def test_unresolved_release(self):
        p=self.expose(self.intent(self.claim()))
        with self.assertRaises(LedgerError): self.l.append(p,self.cmd('release',reviewed=True))
    def test_reviewed_release_preserves_ids(self):
        p=self.ack(self.expose(self.intent(self.claim())))
        p=self.l.append(p,self.cmd('release',reviewed=True))
        p=self.l.append(p,dict(kind='claim',epoch=2,token=OTHER,ttl=1000))
        with self.assertRaises(LedgerError): self.l.append(p,dict(kind='intent',epoch=2,token=OTHER,op=OP,payload_sha=PAYLOAD))
    def test_old_ciphertext_unchanged(self):
        p=self.claim()
        with sqlite3.connect(self.path) as db: old=db.execute('SELECT blob FROM ledger_event WHERE revision=1').fetchone()[0]
        self.intent(p)
        with sqlite3.connect(self.path) as db: self.assertEqual(old,db.execute('SELECT blob FROM ledger_event WHERE revision=1').fetchone()[0])
    def test_tamper_old_event(self):
        p=self.intent(self.claim())
        with sqlite3.connect(self.path) as db:
            b=db.execute('SELECT blob FROM ledger_event WHERE revision=1').fetchone()[0]; b=b[:-1]+bytes([b[-1]^1]); db.execute('UPDATE ledger_event SET blob=?,digest=? WHERE revision=1',(b,sha(b)))
        with self.assertRaises(LedgerError): self.l.inspect(p)
    def test_missing_event(self):
        p=self.intent(self.claim())
        with sqlite3.connect(self.path) as db: db.execute('DELETE FROM ledger_event WHERE revision=1')
        with self.assertRaises(LedgerError): self.l.inspect(p)
    def test_empty_wrong_key(self):
        bad=DeltaLedger(self.path,self.scope,bytes(32),clock=lambda:self.now,synthetic_only=True)
        with self.assertRaises(LedgerError): bad.inspect(GENESIS)
    def test_empty_wrong_scope(self):
        bad=DeltaLedger(self.path,'test/other',self.key,clock=lambda:self.now,synthetic_only=True)
        with self.assertRaises(LedgerError): bad.inspect(GENESIS)
    def test_genesis_tag_tamper(self):
        with sqlite3.connect(self.path) as db: db.execute('UPDATE ledger_head SET genesis_tag=?',('0'*64,))
        with self.assertRaises(LedgerError): self.l.inspect(GENESIS)
    def test_wrong_key_cannot_claim_empty(self):
        bad=DeltaLedger(self.path,self.scope,bytes(32),clock=lambda:self.now,synthetic_only=True)
        with self.assertRaises(LedgerError): bad.append(GENESIS,self.cmd('claim',ttl=1000))
        self.assertFalse(self.l.inspect(GENESIS)['owner'])
    def test_wrong_key(self):
        p=self.claim(); bad=DeltaLedger(self.path,self.scope,bytes(32),clock=lambda:self.now,synthetic_only=True)
        with self.assertRaises(LedgerError): bad.inspect(p)
    def test_wrong_scope(self):
        p=self.claim(); bad=DeltaLedger(self.path,'test/other',self.key,clock=lambda:self.now,synthetic_only=True)
        with self.assertRaises(LedgerError): bad.inspect(p)
    def test_before_commit_failure(self):
        def fault(phase,p):
            if phase=='before_commit': raise OSError('synthetic')
        with self.assertRaises(OSError): self.l.append(GENESIS,self.cmd('claim',ttl=1000),_fault=fault)
        self.assertFalse(self.l.inspect(GENESIS)['owner'])
    def test_after_commit_lost_response(self):
        evidence=[]
        def fault(phase,p):
            if phase=='after_commit': evidence.append(p); raise OSError('synthetic lost response')
        with self.assertRaises(OSError): self.l.append(GENESIS,self.cmd('claim',ttl=1000),_fault=fault)
        with self.assertRaises(LedgerError): self.l.inspect(GENESIS)
        # The injected observer's pin simulates separately available evidence;
        # real independent pin publication is NOT implemented.
        self.assertTrue(self.l.inspect(evidence[0])['owner'])
    def test_competing_clients(self):
        def attempt(token):
            try: return self.client().append(GENESIS,dict(kind='claim',epoch=1,token=token,ttl=1000))
            except LedgerError: return None
        with ThreadPoolExecutor(max_workers=2) as ex: results=list(ex.map(attempt,[TOKEN,OTHER]))
        self.assertEqual(sum(x is not None for x in results),1)
    def test_clock_regression(self):
        p=self.claim(); self.now=9999
        with self.assertRaises(LedgerError): self.intent(p)
    def test_capacity(self):
        p=self.claim()
        with patch('delta_ledger.MAX_EVENTS',1):
            with self.assertRaises(LedgerError): self.intent(p)
        self.assertEqual(self.l.inspect(p)['operations'],{})
    def test_invalid_receipts(self):
        p=self.expose(self.intent(self.claim()))
        for ids in ([],[True],[0],[1,1]):
            with self.assertRaises(LedgerError): self.l.append(p,self.cmd('ack',op=OP,receipts=ids))
    def test_expiry_during_expose(self):
        p=self.intent(self.claim()); times=iter([10999,11000]); self.l.clock=lambda:next(times)
        with self.assertRaises(LedgerError): self.expose(p)
        self.assertEqual(self.l.inspect(p)['operations'][OP]['status'],'intent')
    def test_expiry_during_renew(self):
        p=self.claim(); times=iter([10999,11000]); self.l.clock=lambda:next(times)
        with self.assertRaises(LedgerError): self.l.append(p,self.cmd('renew',ttl=1000))
        self.assertEqual(self.l.inspect(p)['expiry'],11000)
    def test_expiry_during_release(self):
        p=self.claim(); times=iter([10999,11000]); self.l.clock=lambda:next(times)
        with self.assertRaises(LedgerError): self.l.append(p,self.cmd('release',reviewed=True))
        self.assertTrue(self.l.inspect(p)['owner'])
    def test_recovered_after_workspace_loss(self):
        import shutil
        workspace=self.path.parent/'runner'; workspace.mkdir(); (workspace/'state').write_text('temporary')
        p=self.ack(self.expose(self.intent(self.claim()))); shutil.rmtree(workspace)
        self.assertEqual(self.client().inspect(p)['operations'][OP]['receipts'],[123])
    def test_caller_clock_denied(self):
        with self.assertRaises(LedgerError): self.l.append(GENESIS,self.cmd('claim',ttl=1000,at=1))
    def test_full_store_rollback_rejected_by_external_pin(self):
        import shutil
        p=self.claim(); old=self.path.with_name('old.db'); shutil.copyfile(self.path,old)
        latest=self.intent(p); shutil.copyfile(old,self.path)
        with self.assertRaises(LedgerError): self.l.inspect(latest)
    @unittest.skipUnless(hasattr(os,'fork'),'POSIX fixture')
    def test_process_exit_before_commit(self):
        pid=os.fork()
        if pid==0:
            try: self.client().append(GENESIS,self.cmd('claim',ttl=1000),_fault=lambda phase,p: os._exit(0) if phase=='before_commit' else None)
            except BaseException: os._exit(1)
            os._exit(2)
        _,status=os.waitpid(pid,0); self.assertEqual(os.waitstatus_to_exitcode(status),0)
        self.assertFalse(self.l.inspect(GENESIS)['owner'])

if __name__=='__main__': unittest.main()
