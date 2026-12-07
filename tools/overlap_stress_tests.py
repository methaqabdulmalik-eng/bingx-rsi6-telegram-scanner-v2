"""F.7c.1b.3c.3b.2 bounded PG overlap measurements and race checks.
All timings are internal fixture measurements, not Telegram or BingX latency.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import math
import statistics
import threading
import time
import unittest
from unittest.mock import patch
from tools import parallel_manual_tests as baseline
from tools.admission_tests import observation
from tools.dynamic_fifo_tests import P,V
from delta_ledger import LedgerError
from manual_copy_fixture import ManualScript
from original_manual_fixture import run_original_manual
from attempt_dispatch_fixture import ScriptedTransport

N=8

def summary(samples):
    ordered=sorted(samples)
    return dict(n=len(ordered),p50_ms=round(statistics.median(ordered),3),
                p95_ms=round(ordered[math.ceil(.95*len(ordered))-1],3),
                max_ms=round(ordered[-1],3))

class OverlapStressTests(unittest.TestCase):
    setUp=baseline.ParallelTests.setUp
    tearDown=baseline.ParallelTests.tearDown
    alert=baseline.ParallelTests.alert
    records=baseline.ParallelTests.records

    @contextmanager
    def paused(self,outcome,*,expect_failure=False):
        t=ManualScript([outcome])
        entered=threading.Event(); release=threading.Event()
        take=t.take
        def pause(method,payload):
            entered.set()
            if not release.wait(35): raise RuntimeError('fixture gate timeout')
            return take(method,payload)
        with patch.object(t,'take',side_effect=pause),ThreadPoolExecutor(2) as ex:
            future=ex.submit(run_original_manual,self.c,self.signer,t,reviewed=True)
            try:
                self.assertTrue(entered.wait(5))
                yield t,release,future,ex
            finally:
                release.set()
            if expect_failure:
                with self.assertRaises((LedgerError,OSError)): future.result(10)
            else:
                self.assertTrue(future.result(10))

    def burst(self,case):
        start=time.perf_counter_ns()
        start_rev=self.c.pin.revision
        gate=threading.Barrier(4)
        def admit(i):
            if i<5: gate.wait(10)
            snap=observation('LOAD'+str(i)+'-USDT',4 if i%2 else 99)
            t=time.perf_counter_ns()
            ident=self.c.admit(format(i,'064x'),snap)
            return ident,(time.perf_counter_ns()-t)/1e6
        with ThreadPoolExecutor(4) as pool:
            results=list(pool.map(admit,range(1,N)))
        self.assertEqual(sorted(r[0] for r in results),list(range(2,N+1)))
        admissions=[r[1] for r in results]
        pass_ms=[]; first_ms=[]; settlement_ms=[]
        for i in range(1,N+1):
            if i!=1: self.c.advance()
            t=ScriptedTransport({P:[dict(kind='ack',message_id=1000+2*i)],
                                 V:[dict(kind='ack',message_id=1001+2*i)]})
            take=t.take; marks=[]
            def mark(payload):
                marks.append(time.perf_counter_ns())
                return take(payload)
            tick=time.perf_counter_ns()
            with patch.object(t,'take',side_effect=mark):
                self.assertTrue(self.c.dispatch(self.signer,t).run()['initial_acks_complete'])
            pass_ms.append((time.perf_counter_ns()-tick)/1e6)
            first_ms.append((marks[0]-tick)/1e6)
            tick=time.perf_counter_ns()
            self.c.settle()
            settlement_ms.append((time.perf_counter_ns()-tick)/1e6)
            self.assertEqual([p['chat_id'] for p in t.calls],[P,V])
        elapsed=(time.perf_counter_ns()-start)/1e6
        v=self.v.fifo_view(self.c.pin)
        self.assertEqual(v['queue']['items'],[])
        self.assertEqual(set(v['history']),{str(i) for i in range(1,N+1)})
        self.assertEqual(len(v['submissions']),N)
        for i in range(1,N+1):
            self.assertEqual(v['history'][str(i)]['receipts'][P]['message_id'],1000+2*i)
            self.assertEqual(v['history'][str(i)]['receipts'][V]['message_id'],1001+2*i)
        metrics=dict(case=case,alerts=N,initial_receipts=2*N,
                    admissions=summary(admissions),first_exposure=summary(first_ms),
                    alert_pass=summary(pass_ms),settlement=summary(settlement_ms),
                    elapsed_ms=round(elapsed,3),start_revision=start_rev,
                    end_revision=self.c.pin.revision)
        print('F7_OVERLAP_METRICS '+json.dumps(metrics,sort_keys=True),flush=True)

    def test_idle_manual_baseline_burst(self):
        self.burst('manual_idle')
        self.assertEqual(self.records()['11']['status'],'pending')

    def test_burst_completes_during_paused_manual_copy(self):
        with self.paused(dict(kind='ack',receipts=[101])) as (t,release,future,ex):
            self.burst('manual_exposed_waiting')
            self.assertFalse(future.done())
            self.assertEqual(self.records()['11']['status'],'in_flight')
        self.assertEqual(self.records()['11']['destination_id'],101)
        self.assertEqual(len(t.calls),1)
        self.assertFalse(self.c.stopped)

    def test_429_between_alert_intent_and_exposure_cancels_safely(self):
        with self.paused(dict(kind='rate_limited',retry_after=30)) as (t,release,future,ex):
            a=self.alert(); b=self.c.dispatch(self.signer,a)
            original=b._event
            def interleave(kind,dest,**kw):
                result=original(kind,dest,**kw)
                if kind=='intent' and dest==P:
                    release.set()
                    self.assertTrue(future.result(10))
                return result
            with patch.object(b,'_event',side_effect=interleave):
                r=b.run()
            self.assertFalse(r['initial_acks_complete'])
            self.assertEqual(a.calls,[])
            d={x['chat']:x['attempt'] for x in r['destinations']}
            self.assertEqual(d[P]['phase'],'pending')
            self.assertEqual(d[P]['number'],0)
            self.assertEqual(d[V]['phase'],'pending')
            self.assertGreater(r['bot_retry_at_ms'],r['clock'])
            self.assertFalse(self.c.stopped)

    def test_manual_storage_failure_while_alert_exposed_stops_both(self):
        with self.paused(dict(kind='ack',receipts=[101]),expect_failure=True) as (t,release,future,ex):
            a=self.alert(); entered=threading.Event(); resume=threading.Event()
            take=a.take; append=self.v.append
            def pause(payload):
                entered.set()
                if not resume.wait(10): raise RuntimeError('fixture gate timeout')
                return take(payload)
            def write(pin,cmd,**kw):
                if cmd.get('action')=='manual_copy' and cmd.get('phase')=='ack':
                    raise OSError('fixture manual outcome unavailable')
                return append(pin,cmd,**kw)
            with patch.object(a,'take',side_effect=pause),patch.object(self.v,'append',side_effect=write):
                g=ex.submit(self.c.dispatch(self.signer,a).run)
                try:
                    self.assertTrue(entered.wait(5))
                    release.set()
                    with self.assertRaises((LedgerError,OSError)): future.result(10)
                finally:
                    resume.set()
                with self.assertRaises(LedgerError): g.result(10)
            self.assertTrue(self.c.stopped)
            self.assertEqual(len(a.calls),1)
            self.assertEqual(self.records()['11']['status'],'in_flight')
            r=self.v.inspect(self.c.pin)
            self.assertEqual({d['chat']:d['attempt']['phase'] for d in r['destinations']},
                             {P:'exposed',V:'pending'})
            self.assertIsNotNone(self.v.copy_view(self.c.pin)['active'])
            self.assertEqual(self.v.fifo_view(self.c.pin)['history'],{})

if __name__=='__main__': unittest.main(verbosity=2)
