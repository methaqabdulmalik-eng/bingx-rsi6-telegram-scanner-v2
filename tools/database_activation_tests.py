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
from database_activation_fixture import begin_activation,activate,resume_activation,reopen_activated,verify_activation_event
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

    def resume(self,data,v,t,s,old,new,token=NEW,ttl=120000):
        return resume_activation(data,v,t,s,*self.args(),old,new,token,ttl,reviewed=True)

    def test_resume_lost_gate_reply_exact_command(self):
        cp,w,p,v,data,t,s,old,new=self.staged()
        expiry=w.inspect(p)['expiry']; self.stop(old.process)
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry):
            z,q,cmd=self.begin(data,v,t,s,old,new)
            f=fence_view(v)
            self.assertEqual(v.current(),p)
            self.assertEqual(f['status'],'activating')
            with self.assertRaisesRegex(LedgerError,'resume command differs'):
                self.resume(data,v,t,s,old,new,ttl=60000)
            self.assertEqual(fence_view(v),f)
            other,r=self.resume(data,v,t,s,old,new)
            self.assertEqual(owner_view(other,r)['runner_id'],new.runner_id)
            self.assertEqual(fence_view(v)['epoch'],4)
            with self.assertRaises(LedgerError): self.resume(data,v,t,s,old,new)
        self.assertEqual(v.current(),r)
        self.assertEqual(w.fifo_view(p),other.fifo_view(r))

    def test_resume_denies_stopped_successor(self):
        cp,w,p,v,data,t,s,old,new=self.staged()
        expiry=w.inspect(p)['expiry']; self.stop(old.process)
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry):
            self.begin(data,v,t,s,old,new)
            self.stop(new.process)
            with self.assertRaisesRegex(LedgerError,'terminated registered'):
                self.resume(data,v,t,s,old,new)
        self.assertEqual(fence_view(v)['status'],'activating')
        self.assertEqual(v.current(),p)

    def test_resume_refuses_pending_after_rollback(self):
        cp,w,p,v,data,t,s,old,new=self.staged()
        expiry=w.inspect(p)['expiry']; self.stop(old.process)
        def fail(stage,pin):
            if stage=='before_commit': raise OSError('rollback after prepare')
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry):
            z,q,cmd=self.begin(data,v,t,s,old,new)
            with self.assertRaises(OSError): z.append(p,cmd,_fault=fail)
            evidence=v.evidence()
            with self.assertRaisesRegex(LedgerError,'confirmed activation predecessor'):
                self.resume(data,v,t,s,old,new)
        self.assertEqual(v.evidence(),evidence)
        self.assertEqual(fence_view(v)['epoch'],3)

    def test_activation_confirmation_rejects_wrong_command_hash(self):
        cp,w,p,v,data,t,s,old,new=self.staged()
        expiry=w.inspect(p)['expiry']; self.stop(old.process)
        def fail(stage,pin):
            if stage=='after_commit': raise OSError('lost activation reply')
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry):
            z,q,cmd=self.begin(data,v,t,s,old,new)
            with self.assertRaises(OSError): z.append(p,cmd,_fault=fail)
            a,b,c=v.evidence()
            f=fence_view(v)
            bad=dict(f,activation=dict(f['activation'],command_sha='0'*64))
            with z._tx() as cur:
                with self.assertRaisesRegex(LedgerError,'fingerprint differs'):
                    verify_activation_event(z,cur,a,b,bad)
            self.assertEqual(v.confirm(z,b,reviewed=True),b)
        self.assertEqual(fence_view(v)['epoch'],4)

    def test_activated_database_rotation_reopen_and_continue(self):
        cp,w,p,v,data,t,s,old,new=self.staged()
        expiry=w.inspect(p)['expiry']; self.stop(old.process)
        from rotating_segment_ledger import rotate
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry):
            z,q=activate(data,v,t,s,*self.args(),old,new,NEW,120000,reviewed=True)
            r=rotate(z,q,self.reviewer,t.audit_connect,reviewed=True)
            other=reopen_activated(data,v,t,s,*self.args(),r,rotation=r,reviewed=True)
            self.assertEqual(z._base,other._base)
            self.assertEqual(owner_view(other,r)['epoch'],2)
            end,e=other.admit(r,NEW,'b'*64,observation('C-USDT',50),reviewed=True)
            self.assertEqual(e,3)
            self.assertEqual(v.current(),end)
            with self.assertRaises(LedgerError):
                reopen_activated(data,v,t,s,*self.args(),r,rotation=r,reviewed=True)
            with self.assertRaises(LedgerError): self.admit(w,p,2)
        self.assertEqual(audit_history(other,end,reviewed=True)['rotations'],1)
        print('F75_ACTIVATION_RESUME_METRICS '+json.dumps(dict(
              fence_epoch=4,owner_epoch=2,rotations=1,confirmed_revision=end.revision,
              old_source_fenced=True,authorized_to_send=False)),flush=True)

    def test_activated_rotation_lost_reply_requires_exact_confirmation(self):
        cp,w,p,v,data,t,s,old,new=self.staged()
        expiry=w.inspect(p)['expiry']; self.stop(old.process)
        from rotating_segment_ledger import rotate
        def lost(stage,pin):
            if stage=='after_commit': raise OSError('lost rotation reply')
        with patch.object(SegmentedFixtureLedger,'_now',return_value=expiry):
            z,q=activate(data,v,t,s,*self.args(),old,new,NEW,120000,reviewed=True)
            with self.assertRaises(OSError):
                rotate(z,q,self.reviewer,t.audit_connect,reviewed=True,_fault=lost)
            a,r,c=v.evidence()
            self.assertEqual(a,q)
            with self.assertRaises(LedgerError):
                reopen_activated(data,v,t,s,*self.args(),r,rotation=r,reviewed=True)
            other=z._witness_reopen(r)
            v.confirm(other,r,reviewed=True)
            final=reopen_activated(data,v,t,s,*self.args(),r,rotation=r,reviewed=True)
            self.assertEqual(owner_view(final,r)['epoch'],2)
        self.assertEqual(v.current(),r)

if __name__=='__main__': unittest.main(verbosity=2)
