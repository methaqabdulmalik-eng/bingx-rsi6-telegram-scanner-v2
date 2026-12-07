"""Real PostgreSQL checkpoint-backed append tests, no transport binding."""
import json
import time
import unittest
from unittest.mock import patch
from tools import replay_checkpoint_tests as baseline
from tools.admission_tests import observation
from tools.manual_admission_tests import update
from tools.postgres_tests import client,admin,KEY
from tools.dynamic_fifo_tests import TOKEN
from delta_ledger import LedgerError
from checkpoint_write_ledger import CheckpointWriteLedger
from cold_archive import archive_inventory
from manual_copy_fixture import ManualScript
from original_manual_fixture import run_original_manual

class CheckpointWriteTests(unittest.TestCase):
    setUp=baseline.ReplayCheckpointTests.setUp
    tearDown=baseline.ReplayCheckpointTests.tearDown
    alert=baseline.ReplayCheckpointTests.alert
    export=baseline.ReplayCheckpointTests.export
    save=baseline.ReplayCheckpointTests.save
    path=baseline.ReplayCheckpointTests.path
    checkpoint=baseline.ReplayCheckpointTests.checkpoint

    def writer(self,cp,**kw):
        p,b,s=cp
        options=dict(base=p,expected=self.c.pin,blob=b,signature=s,
                     store=self.store,reviewed=True,synthetic_only=True)
        options.update(kw)
        return CheckpointWriteLedger(client,self.scope,KEY,self.signer.public_key(),
                                     self.reviewer.public_key(),**options)
    def admit(self,w,p,i,snap=None,**kw):
        return w.admit(p,TOKEN,format(i,'064x'),snap or observation('LOAD'+str(i)+'-USDT',50),
                       reviewed=True,**kw)
    def test_admission_and_original_reader_equivalence(self):
        cp=self.checkpoint(); w=self.writer(cp)
        p,e=self.admit(w,self.c.pin,1)
        self.assertEqual(e,2)
        self.assertEqual(w.fifo_view(p),self.v.fifo_view(p))
        self.assertEqual(w.audit_full(p,reviewed=True),archive_inventory(self.v,p))
        self.assertFalse(w.inspect(p)['authorized_to_send'])

    def test_preserves_alert_manual_receipts_and_idempotency(self):
        self.assertTrue(self.c.dispatch(self.signer,self.alert()).run()['initial_acks_complete'])
        self.c.settle()
        self.assertTrue(run_original_manual(self.c,self.signer,ManualScript([dict(kind='ack',receipts=[101])]),reviewed=True))
        cp=self.checkpoint(); w=self.writer(cp)
        snap=observation('B-USDT',50)
        p,e=self.admit(w,self.c.pin,1,snap)
        q,e2=self.admit(w,p,1,snap)
        self.assertEqual((q,e2),(p,e))
        p=w.advance(p,TOKEN,reviewed=True)
        self.assertEqual(w.fifo_view(p),self.v.fifo_view(p))
        self.assertEqual(w.manual_view(p),self.v.manual_view(p))
        self.assertEqual(w.copy_view(p),self.v.copy_view(p))
        self.assertEqual(w.audit_full(p,reviewed=True),archive_inventory(self.v,p))

    def test_signed_manual_ingest_preserves_offset(self):
        cp=self.checkpoint(); w=self.writer(cp)
        p,offset=w.ingest_manual(self.c.pin,TOKEN,self.signer,[update(2,12)],reviewed=True)
        self.assertEqual(offset,3)
        self.assertEqual(w.manual_view(p),self.v.manual_view(p))
        self.assertEqual(w.audit_full(p,reviewed=True),archive_inventory(self.v,p))

    def test_stale_pin_and_archive_missing_denied(self):
        cp=self.checkpoint(); w=self.writer(cp)
        p,_=self.admit(w,self.c.pin,1)
        with self.assertRaises(LedgerError): self.admit(w,self.c.pin,2)
        self.c._pin=p
        self.path().parent.joinpath(self.store.name(self.v,cp[0])).unlink()
        with self.assertRaises(LedgerError): self.writer(cp)

    def test_tampered_checkpoint_and_no_bootstrap(self):
        cp=self.checkpoint(); p,b,s=cp
        with self.assertRaises(LedgerError): self.writer((p,b[:-1]+bytes([b[-1]^1]),s))
        w=self.writer(cp)
        with self.assertRaises(LedgerError): w.bootstrap(admin)
        with self.assertRaises(LedgerError): self.writer(cp,reviewed=False)

    def test_rollback_and_lost_response(self):
        cp=self.checkpoint(); w=self.writer(cp); old=self.c.pin
        before=w.audit_full(old,reviewed=True)
        def rollback(stage,p):
            if stage=='before_commit': raise OSError('fixture rollback')
        with self.assertRaises(OSError): self.admit(w,old,1,_fault=rollback)
        self.assertEqual(w.audit_full(old,reviewed=True),before)
        pins=[]; snap=observation('B-USDT',50)
        def lost(stage,p):
            if stage=='after_commit':
                pins.append(p); raise OSError('fixture lost reply')
        with self.assertRaises(OSError): self.admit(w,old,1,snap,_fault=lost)
        with self.assertRaises(LedgerError): w.fifo_view(old)
        p,e=self.admit(w,pins[0],1,snap)
        self.assertEqual((p,e),(pins[0],2))
        self.assertEqual(w.audit_full(p,reviewed=True),archive_inventory(self.v,p))

    def test_expiry_and_logical_bounds_still_enforced(self):
        cp=self.checkpoint(); w=self.writer(cp); old=self.c.pin
        expiry=w.inspect(old)['expiry']
        with patch.object(w,'_now',return_value=expiry):
            with self.assertRaises(LedgerError): self.admit(w,old,1)
        with patch('postgres_ledger.MAX_EVENTS',old.revision):
            with self.assertRaises(LedgerError): self.admit(w,old,1)
        with patch('postgres_ledger.MAX_TOTAL_BYTES',1):
            with self.assertRaises(LedgerError): self.admit(w,old,1)
        self.assertEqual(w.audit_full(old,reviewed=True),archive_inventory(self.v,old))

    def test_corrupted_suffix_rejected_before_append(self):
        cp=self.checkpoint(); w=self.writer(cp)
        p,_=self.admit(w,self.c.pin,1)
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('UPDATE f63_candidate.event SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s AND revision=%s',
                                (self.scope,p.revision))
        finally: db.close()
        with self.assertRaises(LedgerError): self.admit(w,p,2)

    def test_read_count_and_append_timing(self):
        for i in range(1,25):
            self.c.admit(format(i,'064x'),observation('LOAD'+str(i)+'-USDT',50))
        cp=self.checkpoint(); w=self.writer(cp)
        p=self.c.pin; measurements={}
        for name,obj,i in [('full',self.v,25),('suffix',w,26)]:
            tick=time.perf_counter_ns()
            p,_=self.admit(obj,p,i)
            measurements[name]=round((time.perf_counter_ns()-tick)/1e6,3)
        self.assertEqual(w.audit_full(p,reviewed=True),archive_inventory(self.v,p))
        print('F7_CHECKPOINT_WRITE_METRICS '+json.dumps(dict(append_ms=measurements,
              base_revision=cp[0].revision,end_revision=p.revision,
              capacity_reclaimed_bytes=0),sort_keys=True),flush=True)

    def test_checkpoint_preserves_confirmation_order(self):
        # Find two consecutive source IDs whose hashed operation IDs sort in
        # the opposite order. This makes the JSON-order regression explicit.
        from manual_copy_ledger import copy_id
        pairs=[(i,copy_id(self.scope,[i],1)) for i in range(12,112)]
        pair=next(((a,b) for a,b in zip(pairs,pairs[1:]) if a[1]>b[1]),None)
        self.assertIsNotNone(pair)
        (a,oa),(b,ob)=pair
        self.assertTrue(run_original_manual(self.c,self.signer,ManualScript([dict(kind='ack',receipts=[101])]),reviewed=True))
        # Confirm the initial source so it cannot mask the ordering check.
        from manual_confirmation_fixture import run_confirmation
        self.assertTrue(run_confirmation(self.c,self.signer,ManualScript([dict(kind='ack',message_id=401)]),reviewed=True))
        self.c.ingest_manual(self.signer,[update(2,a),update(3,b)],reviewed=True)
        for mid in (102,103):
            self.assertTrue(run_original_manual(self.c,self.signer,ManualScript([dict(kind='ack',receipts=[mid])]),reviewed=True))
        cp=self.checkpoint(); w=self.writer(cp)
        full=self.v.next_confirmation(self.c.pin,TOKEN)
        fast=w.next_confirmation(self.c.pin,TOKEN)
        self.assertEqual(full['op'],oa)
        self.assertEqual(fast,full)
        self.assertEqual(list(w.copy_view(self.c.pin)['copies']),list(self.v.copy_view(self.c.pin)['copies']))
        self.assertEqual(w.audit_full(self.c.pin,reviewed=True),archive_inventory(self.v,self.c.pin))

if __name__=='__main__': unittest.main(verbosity=2)
