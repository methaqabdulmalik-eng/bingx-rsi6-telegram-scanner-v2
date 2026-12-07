"""F.7c.5.4.7a reproducible local recovery workload; no live transport.

Compare identical logical workloads with mandatory witness alone, full
automatic backup, and incremental automatic backup. Time synchronous
admission/rotation confirmation (not Telegram latency). All timings are
observations, not service-level guarantees; no machine-specific speed gate.
"""
import json
import math
import statistics
import time
import unittest
from unittest.mock import patch
from tools import incremental_backup_tests as inc
from tools import automatic_backup_tests as auto
from tools.admission_tests import observation
from tools.manual_admission_tests import update
from tools.dynamic_fifo_tests import TOKEN
from automatic_backup_fixture import enroll_backup,manifest_view
from incremental_backup_fixture import recover_full,MAX_DELTAS
from segmented_backup_fixture import _open_bundle
from database_activation_fixture import open_target
from mandatory_witness_fixture import bind
from segment_history_fixture import audit_history

def stats(samples):
    if not samples: return None
    s=sorted(samples)
    return dict(n=len(s),median_ms=round(statistics.median(s),3),
                p95_ms=round(s[math.ceil(.95*len(s))-1],3),
                max_ms=round(s[-1],3),total_ms=round(sum(s),3))

def timed(fn,*a,**kw):
    t=time.perf_counter_ns()
    result=fn(*a,**kw)
    return result,(time.perf_counter_ns()-t)/1e6

class PerformanceTests(unittest.TestCase):
    setUp=inc.IncrementalTests.setUp
    tearDown=inc.IncrementalTests.tearDown
    alert=inc.IncrementalTests.alert
    export=inc.IncrementalTests.export
    save=inc.IncrementalTests.save
    path=inc.IncrementalTests.path
    checkpoint=inc.IncrementalTests.checkpoint
    admit=inc.IncrementalTests.admit
    settled=inc.IncrementalTests.settled
    segment=inc.IncrementalTests.segment
    ready=inc.IncrementalTests.ready
    turn=inc.IncrementalTests.turn
    reopen=inc.IncrementalTests.reopen
    guarded=inc.IncrementalTests.guarded
    setup_witness=inc.IncrementalTests.setup_witness
    mandatory=inc.IncrementalTests.mandatory
    args=inc.IncrementalTests.args
    bundle=inc.IncrementalTests.bundle
    target=inc.IncrementalTests.target
    drop_test_db=inc.IncrementalTests.drop_test_db
    restore=inc.IncrementalTests.restore
    raw=inc.IncrementalTests.raw

    @staticmethod
    def views(w,p):
        return (w.fifo_view(p),w.manual_view(p),w.copy_view(p),
                w.confirmation_view(p),w.inspect(p))

    def run_workload(self,mode):
        cp,w,p,v=self.mandatory()
        start=p
        b=None
        enrollment_ms=None
        if mode!='witness_only':
            b=(inc.IncrementalTests.binding(self,v) if mode=='incremental'
               else auto.AutomaticTests.binding(self,v))
            _,enrollment_ms=timed(enroll_backup,w,p,v,b,reviewed=True)
        pins=[p]; admissions=[]; rotations=[]; materialize=[]; restores=[]
        reopens=[]; stored=0; equivalent=0; depths=[]; versions=[]
        def materialized(pin):
            if b is None: return None
            raw=self.raw(b,pin)
            manifest=manifest_view(v)
            self.assertEqual(manifest['revision'],pin.revision)
            self.assertEqual(manifest['backup_bytes'],len(raw))
            obj=_open_bundle(self.scope,pin,raw,self.reviewer.public_key(),b.key)
            versions.append(obj['version'])
            if mode=='incremental':
                (full,report),ms=timed(recover_full,v,b,reviewed=True)
                self.assertEqual(report['revision'],pin.revision)
                depths.append(report['chain_depth'])
                materialize.append(ms)
            else: full=raw
            return len(raw),len(full)
        def measure_storage(pin):
            nonlocal stored,equivalent
            sizes=materialized(pin)
            if sizes:
                stored+=sizes[0]; equivalent+=sizes[1]
        measure_storage(p)
        for i in range(1,19):
            (p,entry),ms=timed(self.admit,w,p,i,observation('PERF-'+str(i)+'-USDT',50))
            admissions.append(ms); pins.append(p)
            self.assertEqual(v.current(),p)
            measure_storage(p)
            if i in (9,18):
                old=w
                r,ms=timed(self.turn,w,p)
                rotations.append(ms); pins.append(r); p=r
                self.assertEqual(v.current(),p)
                def reopen_bound():
                    z=self.reopen(cp,r)
                    bind(z,r,v,reopen=lambda q:self.reopen(cp,q),reviewed=True)
                    return z
                w,ms=timed(reopen_bound)
                reopens.append(ms)
                measure_storage(p)
        (p,offset),manual_ms=timed(w.ingest_manual,p,TOKEN,self.signer,[update(2,12)],reviewed=True)
        self.assertEqual(offset,3); pins.append(p)
        measure_storage(p)
        self.assertEqual(v.current(),p)
        self.assertEqual(p.revision-start.revision,21)
        inv=audit_history(w,p,reviewed=True)
        self.assertEqual(inv['rotations'],2)
        before=self.views(w,p)
        self.assertEqual(len(before[0]['queue']['items']),18)
        if b is not None:
            with b.store._tx() as cur:
                cur.execute('SELECT count(*),sum(octet_length(blob)) FROM f75_backup.bundle WHERE scope=%s',(self.scope,))
                count,size=cur.fetchone()
            self.assertEqual((count,size),(len(pins),stored))
            if mode=='incremental':
                self.assertLess(stored,equivalent)
                self.assertGreaterEqual(versions.count(1),2)
                self.assertLessEqual(max(depths),MAX_DELTAS)
            else:
                self.assertEqual(stored,equivalent)
                self.assertEqual(set(versions),{1})
            # Three separate fresh quarantined targets; no primary reads
            # during materialization or import. Excludes provisioning time
            # from import latency, records it separately.
            provision=[]
            with patch.object(w,'connect',side_effect=AssertionError('primary access forbidden')):
                for _ in range(3):
                    if mode=='incremental':
                        (full,report),ms=timed(recover_full,v,b,reviewed=True)
                        self.assertEqual(report['revision'],p.revision)
                        materialize.append(ms)
                    else:
                        full=self.raw(b,p)
                    (t,s),ms=timed(self.target)
                    provision.append(ms)
                    result,ms=timed(self.restore,full,v,t,s)
                    restores.append(ms)
                    self.assertEqual(result['revision'],p.revision)
                    self.assertEqual(len(result['exact_rows']),9)
                    self.assertFalse(result['authorized_to_activate'])
                    self.assertFalse(result['authorized_to_send'])
                    doc=_open_bundle(self.scope,p,full,self.reviewer.public_key(),b.key)
                    z=open_target(doc,t,s,*self.args()[:3],p)
                    self.assertEqual(self.views(z,p),before)
        else: provision=[]
        self.assertEqual(v.current(),p)
        print('F75_PERFORMANCE_METRICS '+json.dumps(dict(
            mode=mode,confirmed_transitions=21,admission=stats(admissions),
            rotation=stats(rotations),rotation_reopen=stats(reopens),
            manual_ingest_ms=round(manual_ms,3),
            enrollment_ms=None if enrollment_ms is None else round(enrollment_ms,3),
            materialize=stats(materialize),target_provision=stats(provision),
            restore_and_audit=stats(restores),stored_bytes=stored,
            equivalent_full_bytes=equivalent,
            saving_pct=None if not equivalent else round(100*(equivalent-stored)/equivalent,2),
            full_snapshots=versions.count(1),delta_snapshots=versions.count(2),
            max_chain_depth=max(depths,default=0),revision=p.revision,
            physical_independence=False,authorized_to_send=False),sort_keys=True),flush=True)

    def test_witness_only_workload(self):
        self.run_workload('witness_only')

    def test_full_backup_workload(self):
        self.run_workload('full')

    def test_incremental_backup_workload(self):
        self.run_workload('incremental')

if __name__=='__main__': unittest.main(verbosity=2)
