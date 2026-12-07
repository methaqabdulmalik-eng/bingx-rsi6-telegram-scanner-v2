"""Isolated PG activation through a single signed replacement event."""
import json
import unittest
from unittest.mock import patch
from tools import database_fence_tests as baseline
from tools import segment_owner_tests as owners
from tools.admission_tests import observation
from tools.dynamic_fifo_tests import TOKEN
from delta_ledger import LedgerError
from segmented_fixture_ledger import SegmentedFixtureLedger,GlobalPin
from database_fence_fixture import enable_fence,fence_view
from database_activation_fixture import begin_activation,activate
from segment_owner_fixture import owner_view
from mandatory_witness_fixture import bind
from segment_history_fixture import audit_history

NEW=owners.NEW

class ActivationTests(unittest.TestCase):
    setUp=baseline.FenceTests.setUp
    tearDown=baseline.FenceTests.tearDown
    alert=baseline.FenceTests.alert
    export=baseline.FenceTests.export
    save=baseline.FenceTests.save
    path=baseline.FenceTests.path
    checkpoint=baseline.FenceTests.checkpoint
    admit=baseline.FenceTests.admit
    settled=baseline.FenceTests.settled
    segment=baseline.FenceTests.segment
    ready=baseline.FenceTests.ready
    turn=baseline.FenceTests.turn
    reopen=baseline.FenceTests.reopen
    guarded=baseline.FenceTests.guarded
    setup_witness=baseline.FenceTests.setup_witness
    mandatory=baseline.FenceTests.mandatory
    args=baseline.FenceTests.args
    bundle=baseline.FenceTests.bundle
    target=baseline.FenceTests.target
    drop_test_db=baseline.FenceTests.drop_test_db
    restore=baseline.FenceTests.restore
    transfer=baseline.FenceTests.transfer
    child=owners.OwnerTests.child
    stop=staticmethod(owners.OwnerTests.stop)

    def staged(self):
        cp,w,p,v=self.mandatory()
        enable_fence(w,p,v,reviewed=True)
        old=self.child(); new=self.child()
        p=old.register(w,p,TOKEN,reviewed=True)
        q,_=self.admit(w,p,1)
        data=self.bundle(w,q,v); t,s=self.target()
        self.restore(data,v,t,s)
        self.transfer(data,v,t,s)
        return cp,w,q,v,data,t,s,old,new

    def begin(self,data,v,t,s,old,new,token=NEW):
        return begin_activation(data,v,t,s,*self.args(),old,new,token,120000,reviewed=True)

    def test_new_owner_continues_only_on_restored_database(self):
        cp,w,p,v,data,t,s,old,new=self.staged()
        fifo=w.fifo_view(p); manual=w.manual_view(p)
        expiry=w.inspect(p)['expiry']; self.stop(old.process)
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry):
            z,q=activate(data,v,t,s,*self.args(),old,new,NEW,120000,reviewed=True)
            self.assertEqual(z.fifo_view(q),fifo)
            self.assertEqual(z.manual_view(q),manual)
            self.assertEqual(owner_view(z,q)['epoch'],2)
            self.assertEqual(fence_view(v)['epoch'],4)
            self.assertEqual(fence_view(v)['status'],'activated')
            with self.assertRaises(LedgerError): z.admit(q,TOKEN,'b'*64,observation('C-USDT',50),reviewed=True)
            with self.assertRaises(LedgerError): self.admit(w,p,2)
            r,e=z.admit(q,NEW,'b'*64,observation('C-USDT',50),reviewed=True)
        self.assertEqual(e,3)
        self.assertEqual(v.current(),r)
        self.assertEqual(w.fifo_view(p),fifo)
        self.assertFalse(audit_history(z,r,reviewed=True)['authorized_to_send'])
        print('F75_ACTIVATION_METRICS '+json.dumps(dict(fence_epoch=4,owner_epoch=2,
              old_source_fenced=True,confirmed_revision=r.revision,
              authorized_to_send=False),sort_keys=True),flush=True)

    def test_live_owner_and_unexpired_owner_denied(self):
        cp,w,p,v,data,t,s,old,new=self.staged()
        expiry=w.inspect(p)['expiry']
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry):
            with self.assertRaisesRegex(LedgerError,'terminated'): self.begin(data,v,t,s,old,new)
        self.stop(old.process)
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry-1):
            with self.assertRaisesRegex(LedgerError,'expired registered'): self.begin(data,v,t,s,old,new)
        self.assertEqual(fence_view(v)['status'],'quarantined')

    def test_wrong_owner_and_reused_token_denied(self):
        cp,w,p,v,data,t,s,old,new=self.staged()
        other=self.child(); self.stop(other.process); self.stop(old.process)
        expiry=w.inspect(p)['expiry']
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry):
            with self.assertRaises(LedgerError): self.begin(data,v,t,s,other,new)
            with self.assertRaises(LedgerError): self.begin(data,v,t,s,old,new,TOKEN)
        self.assertEqual(fence_view(v)['epoch'],2)

    def test_activation_gate_allows_only_exact_command(self):
        cp,w,p,v,data,t,s,old,new=self.staged()
        self.stop(old.process); expiry=w.inspect(p)['expiry']
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry):
            z,q,cmd=self.begin(data,v,t,s,old,new)
            self.assertEqual(q,p)
            self.assertEqual(fence_view(v)['status'],'activating')
            with self.assertRaisesRegex(LedgerError,'writer fenced'):
                z.append(p,dict(cmd,ttl=60000))
            with self.assertRaisesRegex(LedgerError,'writer fenced'):
                v.prepare(p,GlobalPin(p.revision+1,'f'*64),writer=fence_view(v)['target'],reviewed=True)
            with self.assertRaisesRegex(LedgerError,'writer fenced'):
                self.turn(w,p)
            r=z.append(p,cmd)
        self.assertEqual(v.current(),r)
        self.assertEqual(fence_view(v)['status'],'activated')

    def test_lost_reply_after_owner_commit_reconciles_exact_pending(self):
        cp,w,p,v,data,t,s,old,new=self.staged()
        self.stop(old.process); expiry=w.inspect(p)['expiry']
        def lost(stage,pin):
            if stage=='after_commit': raise OSError('activation reply lost')
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry):
            z,q,cmd=self.begin(data,v,t,s,old,new)
            with self.assertRaises(OSError): z.append(q,cmd,_fault=lost)
            a,b,c=v.evidence()
            self.assertEqual(a,p); self.assertIsNotNone(b)
            self.assertEqual(fence_view(v)['status'],'activating')
            with self.assertRaises(LedgerError): self.admit(w,p,2)
            self.assertEqual(v.confirm(z,b,reviewed=True),b)
        self.assertEqual(fence_view(v)['status'],'activated')
        self.assertEqual(owner_view(z,b)['runner_id'],new.runner_id)

    def test_rollback_after_prepare_blocks_both_databases(self):
        cp,w,p,v,data,t,s,old,new=self.staged()
        self.stop(old.process); expiry=w.inspect(p)['expiry']
        def lost(stage,pin):
            if stage=='before_commit': raise OSError('activation rollback')
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry):
            z,q,cmd=self.begin(data,v,t,s,old,new)
            with self.assertRaises(OSError): z.append(q,cmd,_fault=lost)
            a,b,c=v.evidence()
            self.assertEqual(a,p); self.assertIsNotNone(b)
            self.assertEqual(owner_view(z,p)['epoch'],1)
            with self.assertRaises(LedgerError): z.append(q,cmd)
            with self.assertRaises(LedgerError): v.confirm(z,b,reviewed=True)
            with self.assertRaises(LedgerError): self.admit(w,p,2)
        self.assertEqual(fence_view(v)['status'],'activating')

if __name__=='__main__': unittest.main(verbosity=2)
