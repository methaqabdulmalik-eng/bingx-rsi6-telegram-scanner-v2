"""Real PG single-prefix reclamation, disposable fixture scopes only."""
import json
import unittest
from unittest.mock import patch
from tools import checkpoint_write_tests as baseline
from tools.admission_tests import observation
from tools.postgres_tests import admin,client,KEY
from tools.dynamic_fifo_tests import TOKEN
from tools.manual_admission_tests import update
from delta_ledger import LedgerError
from cold_archive import archive_inventory
from hot_reclaim_fixture import reclaim_prefix,ReclaimedFixtureLedger
from manual_copy_fixture import ManualScript
from original_manual_fixture import run_original_manual
from manual_confirmation_fixture import run_confirmation

class ReclaimTests(unittest.TestCase):
    setUp=baseline.CheckpointWriteTests.setUp
    tearDown=baseline.CheckpointWriteTests.tearDown
    alert=baseline.CheckpointWriteTests.alert
    export=baseline.CheckpointWriteTests.export
    save=baseline.CheckpointWriteTests.save
    path=baseline.CheckpointWriteTests.path
    checkpoint=baseline.CheckpointWriteTests.checkpoint
    admit=baseline.CheckpointWriteTests.admit

    def settled(self):
        self.assertTrue(self.c.dispatch(self.signer,self.alert()).run()['initial_acks_complete'])
        self.c.settle()
        self.assertTrue(run_original_manual(self.c,self.signer,ManualScript([dict(kind='ack',receipts=[101])]),reviewed=True))
        self.assertTrue(run_confirmation(self.c,self.signer,ManualScript([dict(kind='ack',message_id=401)]),reviewed=True))
        return self.checkpoint()

    def reclaim(self,cp,**kw):
        p,b,s=cp
        options=dict(reviewed=True,synthetic_only=True)
        options.update(kw)
        return reclaim_prefix(self.v,p,self.store,b,s,admin,**options)

    def reopen(self,cp,expected=None):
        return ReclaimedFixtureLedger(client,self.scope,KEY,self.signer.public_key(),
                     self.reviewer.public_key(),base=cp[0],expected=expected or self.c.pin,
                     store=self.store,reviewed=True,synthetic_only=True)

    def test_reclaims_hot_rows_and_preserves_all_views(self):
        cp=self.settled(); p=cp[0]
        before=archive_inventory(self.v,p)
        fifo=self.v.fifo_view(p); manual=self.v.manual_view(p)
        copies=self.v.copy_view(p); confirms=self.v.confirmation_view(p)
        result=self.reclaim(cp)
        w=self.reopen(cp)
        audit=w.audit_archive(p,reviewed=True)
        self.assertEqual(audit['inventory'],before)
        self.assertEqual(audit['hot_events'],0)
        self.assertEqual(audit['hot_ciphertext_bytes'],0)
        self.assertEqual(w.fifo_view(p),fifo)
        self.assertEqual(w.manual_view(p),manual)
        self.assertEqual(w.copy_view(p),copies)
        self.assertEqual(w.confirmation_view(p),confirms)
        self.assertEqual(result['removed_hot_events'],p.revision)
        self.assertEqual(result['removed_hot_ciphertext_bytes'],before['encrypted_event_bytes'])
        self.assertFalse(result['absolute_limits_reset'])
        self.assertFalse(result['authorized_to_send'])
        with self.assertRaises(LedgerError): self.v.fifo_view(p)
        print('F7_RECLAIM_METRICS '+json.dumps(result,sort_keys=True),flush=True)

    def test_continuation_and_reopen_with_new_suffix(self):
        cp=self.settled(); self.reclaim(cp)
        w=self.reopen(cp)
        snap=observation('B-USDT',50)
        p,e=self.admit(w,cp[0],1,snap)
        self.assertEqual(e,2)
        q,e2=self.admit(w,p,1,snap)
        self.assertEqual((q,e2),(p,e))
        p,offset=w.ingest_manual(p,TOKEN,self.signer,[update(2,12)],reviewed=True)
        self.assertEqual(offset,3)
        reopened=self.reopen(cp,p)
        self.assertEqual(reopened.fifo_view(p),w.fifo_view(p))
        self.assertEqual(reopened.manual_view(p),w.manual_view(p))
        audit=reopened.audit_archive(p,reviewed=True)
        self.assertEqual(audit['hot_events'],p.revision-cp[0].revision)
        self.assertEqual(audit['inventory']['settled_alerts'],1)

    def test_unresolved_or_pending_work_blocks_reclaim(self):
        cp=self.checkpoint()
        with self.assertRaises(LedgerError): self.reclaim(cp)
        self.assertEqual(archive_inventory(self.v,cp[0])['revision'],cp[0].revision)

    def test_rollback_restores_original_log(self):
        cp=self.settled(); before=archive_inventory(self.v,cp[0])
        def fault(stage):
            if stage=='before_commit': raise OSError('fixture rollback')
        with self.assertRaises(OSError): self.reclaim(cp,_fault=fault)
        self.assertEqual(archive_inventory(self.v,cp[0]),before)
        with self.assertRaises(LedgerError): self.reopen(cp)
        self.reclaim(cp)
        self.assertEqual(self.reopen(cp).audit_archive(cp[0],reviewed=True)['inventory'],before)

    def test_lost_commit_reply_requires_reviewed_reopen(self):
        cp=self.settled()
        def fault(stage):
            if stage=='after_commit': raise OSError('fixture lost reply')
        with self.assertRaises(OSError): self.reclaim(cp,_fault=fault)
        with self.assertRaises(LedgerError): self.reclaim(cp)
        self.assertEqual(self.reopen(cp).audit_archive(cp[0],reviewed=True)['hot_events'],0)

    def test_missing_archive_blocks_activation(self):
        cp=self.settled(); self.reclaim(cp)
        self.path().unlink()
        with self.assertRaises(LedgerError): self.reopen(cp)

    def test_wrong_pin_and_tampered_checkpoint_denied(self):
        cp=self.settled(); p,b,s=cp
        with self.assertRaises(LedgerError): self.reclaim((p,b[:-1]+bytes([b[-1]^1]),s))
        self.c.admit('b'*64,observation('B-USDT',50))
        with self.assertRaises(LedgerError): self.reclaim(cp)
        self.assertEqual(archive_inventory(self.v,self.c.pin)['revision'],self.c.pin.revision)

    def test_adapter_cannot_modify_marker_or_delete_suffix(self):
        cp=self.settled(); self.reclaim(cp)
        w=self.reopen(cp)
        p,_=self.admit(w,cp[0],1)
        import psycopg2
        for sql in ('DELETE FROM f63_candidate.event WHERE scope=%s',
                    'DELETE FROM f63_candidate.reclaimed_prefix WHERE scope=%s',
                    'UPDATE f63_candidate.reclaimed_prefix SET digest=digest WHERE scope=%s'):
            db=client()
            try:
                with db.cursor() as cur:
                    with self.assertRaises(psycopg2.errors.InsufficientPrivilege): cur.execute(sql,(self.scope,))
            finally: db.rollback(); db.close()
        self.assertEqual(w.audit_archive(p,reviewed=True)['hot_events'],1)

if __name__=='__main__': unittest.main(verbosity=2)
