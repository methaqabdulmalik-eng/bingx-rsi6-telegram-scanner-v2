"""F.5 synthetic, offline benchmark. No credentials or live network.
Run in network-denied process; all market and Telegram inputs are injected.
Each invocation measures one fresh bounded workspace; no production changes.
"""
import argparse
from collections import defaultdict
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import logging
import math
import os
from pathlib import Path
import resource
import tempfile
import threading
import time
from unittest.mock import patch


def stats(values):
    ordered=sorted(values)
    if not ordered: return {'n':0,'mean_ms':None,'p50_ms':None,'p95_ms':None,'p99_ms':None,'max_ms':None}
    def q(p): return ordered[math.ceil(p*len(ordered))-1]*1000
    return {'n':len(ordered),'mean_ms':sum(ordered)*1000/len(ordered),'p50_ms':q(.5),'p95_ms':q(.95),'p99_ms':q(.99),'max_ms':q(1)}


def run(pairs, signals, latency_ms, limit, *, compact_head=False, atomic_fifo_completion=False):
    if not 1<=pairs<=1000 or not 0<=signals<=min(pairs,128) or not 0<=latency_ms<=100 or not 1<=limit<=256:
        raise ValueError('Invalid bounded synthetic scenario')
    # Explicit synthetic config for import only, never inherited credentials.
    with patch.dict(os.environ,{'TELEGRAM_BOT_TOKEN':'TEST_ONLY','TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','TELEGRAM_ALLOWED_USER_ID':'123'},clear=True):
        import scanner as s
    import state_store as ss
    from fenced_vault import FencedVault
    from fenced_session import MirroredSession
    from fenced_runtime import IsolatedRuntime
    from session_state import initialize
    from signal_outbox import DurableOutbox
    from monitoring import SessionMetrics
    from recovery_policy import FreshnessPolicy
    import fenced_vault as fv
    times=defaultdict(list); guard=threading.Lock(); counters=defaultdict(int); enqueued_at={}
    def observe(name, elapsed):
        with guard: times[name].append(elapsed)
    def wrap(original,name, count_bytes=False):
        def measured(*a,**kw):
            start=time.perf_counter()
            result=original(*a,**kw)
            observe(name,time.perf_counter()-start)
            if count_bytes:
                with guard: counters[name+'_bytes']+=len(result) if isinstance(result,bytes) else len(a[1])
            return result
        return measured
    class Metrics(SessionMetrics):
        def acknowledgement(self,destination,seconds):
            super().acknowledgement(destination,seconds)
            if type(seconds) in (int,float) and math.isfinite(seconds) and seconds>=0: observe('ack_'+destination,seconds)
    symbols=[f'C{i:04d}-USDT' for i in range(pairs)]
    # Spread signals across the market; all other candles flat (RSI 50).
    signal_symbols={symbols[i*pairs//signals] for i in range(signals)} if signals else set()
    stamp=int(time.time()*1000)//3600000*3600000
    def candles(symbol,interval):
        start=time.perf_counter()
        rows=[dict(close=float(200-i if symbol in signal_symbols else 100),time=stamp-(99-i)*3600000,status='Live' if i==99 else 'Closed') for i in range(100)]
        observe('fixture_candles',time.perf_counter()-start)
        return rows
    first_send=None; final_scan=None; sent=[]
    def transport(method,payload):
        nonlocal first_send
        start=time.perf_counter()
        if method not in ('sendMessage','editMessageText'): raise AssertionError('Unexpected transport')
        if method=='sendMessage' and first_send is None: first_send=start
        if latency_ms: time.sleep(latency_ms/1000)
        sent.append(method)
        observe('synthetic_transport',time.perf_counter()-start)
        return {'message_id':payload.get('message_id',len(sent))}
    with tempfile.TemporaryDirectory() as d, ExitStack() as stack:
        root=Path(d); source=root/'source'; source.mkdir(); initialize(source,123,'-100456'); runner=root/'runner'; runner.mkdir()
        store,pin=FencedVault.create(root/'vault','benchmark/synthetic',bytes(range(32)),source, **({'compact_head': True} if compact_head else {}))
        lease,_=store.claim(runner,pin,ttl_ms=3600000)
        stack.enter_context(ss.session_lock(runner/'.scanner-session.lock'))
        stop=threading.Event(); session=MirroredSession(store,lease,runner,stop_requested=stop.is_set,request_stop=stop.set)
        state=session.alert.load(); out=DurableOutbox(session.alert,state); metrics=Metrics()
        rt=IsolatedRuntime(session,transport,s.TelegramRejected,pressure_limit=limit,journal_reserve=8,protect_journal=True,shared_cooldown=True,read_rejected_type=s.TelegramReadError,atomic_fifo_completion=atomic_fifo_completion)
        # Timings are nested, not additive; raw local writes exclude SQLite's internal I/O.
        for obj,name,metric,byt in [(ss,'atomic_write','checkpoint_write',True),(ss,'read_copy','checkpoint_read',False),(ss,'_validate' if hasattr(ss,'_validate') else 'validated','state_validation',False),(store,'_encode','head_encode',True),(store,'_read','head_read',False),(store,'mirror_checkpoint','mirror',False),(fv,'seal','snapshot_seal',True),(out,'complete','complete',False)]:
            stack.enter_context(patch.object(obj,name,wrap(getattr(obj,name),metric,byt)))
        original_enqueue=out.enqueue
        def enqueue(snapshot):
            start=time.perf_counter(); entry=original_enqueue(snapshot)
            end=time.monotonic()
            with guard:
                enqueued_at[(snapshot['symbol'],snapshot['detected_monotonic'])]=end
            observe('enqueue',time.perf_counter()-start)
            return entry
        stack.enter_context(patch.object(out,'enqueue',enqueue))
        # Distinguish durable-acceptance-to-dispatch from total detection age.
        original_process=s.process_scan_result
        def process(state,item,*a,**kw):
            now=time.monotonic()
            with guard: accepted=enqueued_at.pop((item['symbol'],item['detected_monotonic']))
            observe('queue_wait_after_acceptance',now-accepted)
            observe('detection_to_dispatch',now-item['detected_monotonic'])
            return original_process(state,item,*a,**kw)
        original_scan=s.scan_one_timeframe
        def scan(symbol,tf):
            nonlocal final_scan
            start=time.perf_counter(); result=original_scan(symbol,tf); end=time.perf_counter()
            observe('scan_compute',end-start)
            with guard: final_scan=max(final_scan or end,end)
            return result
        for name,value in {'STATE_FILE':runner/'alert_state.json','_alert_checkpoint':session.alert,'_signal_outbox':out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':stop,'_telegram_stop_event':stop,'_session_deadline':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','MAX_WORKERS':4,'_metrics':metrics,'scan_one_timeframe':scan,'process_scan_result':process}.items(): stack.enter_context(patch.object(s,name,value))
        stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=symbols))
        stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))
        stack.enter_context(patch.object(s,'get_klines',side_effect=candles))
        stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('unguarded transport')))
        start=time.perf_counter(); cpu=time.process_time(); seen=set(); priority=(); cycles=[]
        for _ in range(pairs+1):
            report=s.scan_cycle(state,priority=priority,alert_api=rt.alert_api,pressure_limit=limit,journal_admit=rt.journal_admit,journal_prepare=rt.prepare_replay,atomic_fifo_completion=atomic_fifo_completion)
            seen.update(report.results); priority=report.next_priority
            cycles.append({'validated':len(report.results),'unattempted':len(report.unattempted),'stop':report.stop_reason,'dispatch':report.dispatch_counts})
            if len(seen)==pairs: break
            if not report.results or stop.is_set(): raise RuntimeError('No progress or session stop')
        elapsed=time.perf_counter()-start; cpu=time.process_time()-cpu
        evidence=store.recovery_evidence(store.inspect()[0]); journal=evidence['journal']; pending=out.depth()
        expected_ops=4*signals
        if (len(seen)!=pairs or pending or stop.is_set() or enqueued_at
                or len(journal)!=expected_ops or any(v['status']!='acknowledged' for v in journal.values())
                or sent.count('sendMessage')!=2*signals or sent.count('editMessageText')!=2*signals
                or len(state['zones'])!=signals):
            raise RuntimeError('Synthetic coverage or receipt gate failed')
        return {'atomic_fifo_completion':atomic_fifo_completion,'compact_head':compact_head,'pairs':pairs,'signals':signals,'latency_ms':latency_ms,'limit':limit,'workers':4,'cycles':cycles,'unique_pairs':len(seen),'wall_seconds':elapsed,'cpu_seconds':cpu,'peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'db_bytes':store.path.stat().st_size,'checkpoint_bytes':sum(p.stat().st_size for p in runner.glob('*.json*')),'journal_rows':len(journal),'pending':pending,'first_send_before_final_scan':first_send is not None and first_send<final_scan,'first_send_ms':None if first_send is None else (first_send-start)*1000,'stage_stats':{k:stats(v) for k,v in times.items()},'byte_counters':dict(counters),'metrics':metrics.snapshot({},elapsed)}


def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--pairs',type=int,required=True); ap.add_argument('--signals',type=int,required=True); ap.add_argument('--latency-ms',type=int,default=5); ap.add_argument('--limit',type=int,default=64); ap.add_argument('--compact-head',action='store_true'); ap.add_argument('--atomic-fifo-completion',action='store_true'); args=ap.parse_args()
    logging.disable(logging.CRITICAL)
    print(json.dumps(run(args.pairs,args.signals,args.latency_ms,args.limit,compact_head=args.compact_head,atomic_fifo_completion=args.atomic_fifo_completion),indent=2,allow_nan=False))

if __name__=='__main__': main()
