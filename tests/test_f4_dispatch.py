"""F.4 offline backpressure and shared cooldown regression probes."""
from contextlib import ExitStack
import threading
import unittest
from unittest.mock import Mock, patch

from dispatch_control import BotCooldownDeferred
from disaster_recovery import VaultError
from fenced_runtime import FencedReceiver, IsolatedRuntime, retry_api
from monitoring import SessionMetrics
from recovery_policy import FreshnessPolicy
from scan_engine import scan_pairs
from signal_outbox import DurableOutbox, OutboxError
from test_delivery_state import item
from test_signal_outbox import snap
import test_fenced_runtime as fixtures

s=fixtures.s


class PressureTests(unittest.TestCase):
    def test_reservations_limit_unprocessed_results(self):
        accepted=[]; calls=[]
        def scan(symbol,tf):
            calls.append(symbol); return dict(symbol=symbol,timeframe=tf,rsi=50)
        r=scan_pairs(list('ABCDE'),['1h'],scan,max_workers=4,
                     on_result=accepted.append,admit=lambda pending: len(accepted)+pending<2)
        self.assertEqual(len(accepted),2); self.assertCountEqual(calls,['A','B'])
        self.assertEqual(r.stop_reason,'dispatch_backpressure'); self.assertEqual(r.coverage,40)
        self.assertEqual(r.next_priority,(('C','1h'),('D','1h'),('E','1h')))
    def test_no_capacity_no_market_calls(self):
        fake=Mock(); r=scan_pairs(['A','B'],['1h'],fake,admit=lambda _:False)
        fake.assert_not_called(); self.assertEqual(len(r.unattempted),2)
        self.assertEqual(r.stop_reason,'dispatch_backpressure')
    def test_failed_scan_releases_reservation_for_next_pair(self):
        from market_data import MarketDataError
        accepted=[]; calls=[]
        def scan(symbol,tf):
            calls.append(symbol)
            if symbol=='A': raise MarketDataError('Not enough candles')
            return dict(symbol=symbol,timeframe=tf,rsi=50)
        r=scan_pairs(['A','B'],['1h'],scan,max_workers=1,on_result=accepted.append,
                     admit=lambda pending:len(accepted)+pending<1)
        self.assertEqual(calls,['A','B']); self.assertEqual(len(accepted),1)
        self.assertEqual(r.missing,(('A','1h'),))
    def test_synthetic_550_pairs_priority_rotates_without_silent_coverage(self):
        symbols=[f'C{i}' for i in range(550)]; seen=set(); priority=()
        for _ in range(18):
            accepted=[]
            r=scan_pairs(symbols,['1h'],lambda symbol,tf:dict(symbol=symbol,timeframe=tf,rsi=50),
                         max_workers=4,priority=priority,on_result=accepted.append,
                         admit=lambda pending:len(accepted)+pending<32)
            self.assertEqual(len(r.results),32); self.assertEqual(len(r.unattempted),518)
            seen.update(r.results); priority=r.next_priority
        self.assertEqual(len(seen),550)
    def test_drained_capacity_allows_priority_resumption(self):
        calls=[]
        def scan(symbol,tf): calls.append(symbol); return dict(symbol=symbol,timeframe=tf,rsi=50)
        first=scan_pairs(['A','B','C'],['1h'],scan,max_workers=1,admit=lambda n:len(calls)<1)
        calls.clear()
        second=scan_pairs(['A','B','C'],['1h'],scan,max_workers=1,priority=first.next_priority,admit=lambda n:True)
        self.assertEqual(calls,['B','C','A']); self.assertEqual(second.coverage,100)


class RuntimePressureTests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.RuntimeTests('test_retry_same_id_after_durable_429')
        self.addCleanup(self.f.doCleanups); self.f.setUp()
    def api(self, stream, transport):
        return retry_api(self.f.session,stream,transport,s.TelegramRejected,shared_cooldown=True)
    def poller(self, transport):
        return FencedReceiver(self.f.session,transport,clock=lambda:self.f.mono,read_rejected_type=s.TelegramReadError)
    def test_alert_429_defers_manual_without_attempt_or_journal_row(self):
        f=self.f; p=f.alert(); reject=Mock(side_effect=s.TelegramRejected(429,5))
        with self.assertRaises(s.TelegramRejected): self.api('alert',reject)('sendMessage',p)
        fake=Mock(return_value={'message_id':71}); pub=f.manual(self.api('manual',fake)); pub.ingest([fixtures.update(text='fixture')]); self.assertTrue(pub.run_one())
        self.assertEqual(pub.records['9']['attempts'],0); self.assertEqual(pub.records['9']['status'],'pending'); fake.assert_not_called()
        self.assertEqual(len(f.journal()),1); self.assertFalse(f.stop.is_set())
        f.now+=5000; self.assertTrue(pub.run_one()); self.assertEqual(pub.records['9']['attempts'],1); self.assertEqual(pub.records['9']['destination_id'],71)
    def test_manual_429_defers_alert_without_durable_intent(self):
        f=self.f; fake=Mock(side_effect=s.TelegramRejected(429,3)); pub=f.manual(self.api('manual',fake)); pub.ingest([fixtures.update(text='fixture')]); pub.run_one()
        p=f.alert(); alert=Mock(return_value={'message_id':7}); api=self.api('alert',alert)
        with self.assertRaises(BotCooldownDeferred) as ctx: api('sendMessage',p)
        self.assertEqual(ctx.exception.seconds,3); alert.assert_not_called(); self.assertEqual(len(f.journal()),1); self.assertFalse(f.stop.is_set())
        f.now+=3000; api('sendMessage',p); alert.assert_called_once(); self.assertEqual(len(f.journal()),2)
    def test_read_429_defers_write_and_next_read(self):
        f=self.f; fake=Mock(side_effect=[{'url':''},s.TelegramReadError(429,6),{'url':''},[]]); poll=self.poller(fake); pub=f.manual(); self.assertTrue(poll.check_webhook())
        with self.assertRaises(s.TelegramReadError): poll.poll(pub)
        with self.assertRaises(s.TelegramReadError) as ctx: poll.check_webhook()
        self.assertEqual(ctx.exception.retry_after,6); self.assertEqual(fake.call_count,2)
        p=f.alert(); send=Mock(return_value={'message_id':7})
        with self.assertRaises(BotCooldownDeferred): self.api('alert',send)('sendMessage',p)
        send.assert_not_called(); self.assertEqual(f.journal(),{})
        f.now+=6000; self.assertTrue(poll.check_webhook()); self.assertEqual(poll.poll(pub),[]); self.assertFalse(f.stop.is_set())
    def test_write_429_defers_poll_and_discards_offset_permit(self):
        f=self.f; fake=Mock(side_effect=[{'url':''},[fixtures.update(text='fixture')],[]]); poll=self.poller(fake); pub=f.manual(); poll.check_webhook(); poll.poll(pub)
        p=f.alert(); send=Mock(side_effect=s.TelegramRejected(429,3))
        with self.assertRaises(s.TelegramRejected): self.api('alert',send)('sendMessage',p)
        with self.assertRaises(s.TelegramReadError): poll.poll(pub)
        self.assertEqual(fake.call_count,2); f.now+=3000; poll.poll(pub); self.assertNotIn('offset',fake.call_args.args[1])
    def test_shorter_cooldown_cannot_reduce_durable_deadline(self):
        f=self.f; f.store.record_read_rate_limit(f.lease,10); f.now+=1000; f.store.record_read_rate_limit(f.lease,1)
        with self.assertRaises(BotCooldownDeferred) as ctx: f.store.check_bot_cooldown(f.lease)
        self.assertEqual(ctx.exception.seconds,9)
    def test_read_cooldown_survives_new_epoch(self):
        from fenced_session import MirroredSession
        from state_store import session_lock
        f=self.f; f.store.record_read_rate_limit(f.lease,120); f.now+=60000
        pin=f.store.retire_unexposed(f.store.inspect()[0],termination_reviewed=True)
        target=f.root/'replacement'; target.mkdir(); lease,_=f.store.claim(target,pin)
        with session_lock(target/'.scanner-session.lock'):
            sess=MirroredSession(f.store,lease,target); fake=Mock(return_value={'url':''}); poll=FencedReceiver(sess,fake,read_rejected_type=s.TelegramReadError)
            with self.assertRaises(s.TelegramReadError) as ctx: poll.check_webhook()
            self.assertEqual(ctx.exception.retry_after,60); fake.assert_not_called()
    def test_read_rate_limit_commit_failure_is_not_safe_deferral(self):
        f=self.f; fake=Mock(side_effect=s.TelegramReadError(429,10)); poll=self.poller(fake)
        with patch.object(f.store,'record_read_rate_limit',side_effect=OSError()),self.assertRaises(VaultError): poll.check_webhook()
        self.assertTrue(f.stop.is_set()); fake.assert_called_once()
    def test_non429_does_not_extend_shared_cooldown(self):
        f=self.f; fake=Mock(side_effect=s.TelegramReadError(403)); poll=self.poller(fake)
        with self.assertRaises(s.TelegramReadError): poll.check_webhook()
        f.store.check_bot_cooldown(f.lease); self.assertFalse(f.stop.is_set())
    def test_invalid_runtime_limit_rejected_before_receiver_registration(self):
        f=self.f
        for limit in (0,True,2049,-1):
            with self.assertRaises(ValueError): IsolatedRuntime(f.session,Mock(),s.TelegramRejected,pressure_limit=limit)
        with self.assertRaises(ValueError): IsolatedRuntime(f.session,Mock(),s.TelegramRejected,shared_cooldown=True)
        self.assertFalse(getattr(f.session,'_receiver_bound',False))
    def test_pressure_actual_scanner_keeps_accepted_fifo_and_independent_delivery(self):
        f=self.f; st=f.session.alert.load(); out=DurableOutbox(f.session.alert,st)
        scanned=threading.Event(); first=threading.Event(); calls=[]; observed=[]
        # The second market result must be able to complete while send is blocked.
        def scan(symbol,tf):
            if symbol=='B-USDT': scanned.set()
            return item(symbol=symbol,rsi=4)
        def transport(method,payload):
            calls.append(method)
            if not first.is_set(): first.set(); observed.append(scanned.wait(3))
            return {'message_id':payload.get('message_id',len(calls))}
        with ExitStack() as stack:
            for name,value in {'STATE_FILE':f.runner/'alert_state.json','_alert_checkpoint':f.session.alert,'_signal_outbox':out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':f.stop,'_telegram_stop_event':f.stop,'_session_deadline':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','MAX_WORKERS':4,'_metrics':SessionMetrics()}.items(): stack.enter_context(patch.object(s,name,value))
            stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=['A-USDT','B-USDT','C-USDT','D-USDT']))
            stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))
            stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=scan))
            stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('unguarded')))
            r=s.scan_cycle(st,alert_api=self.api('alert',transport),pressure_limit=2)
            self.assertEqual(r.stop_reason,'dispatch_backpressure'); self.assertEqual(r.coverage,50); self.assertEqual(r.dispatch_counts,{'sent':2})
            self.assertEqual(r.next_priority,(('C-USDT','1h'),('D-USDT','1h')))
            self.assertEqual(out.depth(),0); self.assertFalse(out.failed); self.assertFalse(f.stop.is_set())
            self.assertEqual(observed,[True]); self.assertEqual(s._metrics.counts['outbox_accepted'],2)
            r2=s.scan_cycle(st,priority=r.next_priority,alert_api=self.api('alert',transport),pressure_limit=2)
            self.assertEqual(r2.dispatch_counts,{'sent':2}); self.assertEqual(set(r2.results),{('C-USDT','1h'),('D-USDT','1h')})
        self.assertEqual(len([m for m in calls if m=='sendMessage']),8)
        self.assertEqual(len(f.journal()),16); self.assertEqual(out.depth(),0)
        self.assertEqual(set(f.evidence()['checkpoints']['alert_state.json']['zones']),{f'{x}-USDT|1h' for x in 'ABCD'})
    def test_scanner_shared_429_defers_other_destination_then_recovers_both(self):
        f=self.f; st=f.session.alert.load(); out=DurableOutbox(f.session.alert,st); sent=[]
        def transport(method,payload):
            if method=='sendMessage':
                sent.append(payload['chat_id'])
                if len(sent)==1: raise s.TelegramRejected(429,3)
            return {'message_id':payload.get('message_id',len(sent)+10)}
        with ExitStack() as stack:
            for name,value in {'STATE_FILE':f.runner/'alert_state.json','_alert_checkpoint':f.session.alert,'_signal_outbox':out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':f.stop,'_telegram_stop_event':f.stop,'_session_deadline':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','MAX_WORKERS':1,'_metrics':SessionMetrics()}.items(): stack.enter_context(patch.object(s,name,value))
            stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=['A-USDT']))
            stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))
            stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=lambda symbol,tf:item(symbol=symbol)))
            stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('unguarded')))
            stack.enter_context(patch.object(s.time,'time',side_effect=lambda:f.now/1000))
            api=self.api('alert',transport)
            r=s.scan_cycle(st,alert_api=api,pressure_limit=2)
            self.assertEqual(r.dispatch_counts,{'send_failed':1}); self.assertEqual(sent,['123']); self.assertEqual(len(f.journal()),1)
            self.assertFalse(f.stop.is_set())
            f.now+=2999; s.scan_cycle(st,alert_api=api,pressure_limit=2); self.assertEqual(sent,['123'])
            f.now+=1; r=s.scan_cycle(st,alert_api=api,pressure_limit=2); self.assertEqual(r.dispatch_counts,{'sent':1})
        self.assertEqual(sent,['123','123','-100456']); self.assertEqual(st['zones'],{'A-USDT|1h':'long'})
        self.assertEqual(len(f.journal()),4); self.assertTrue(all(r['status']=='acknowledged' for r in f.journal().values()))
    def test_full_runtime_uses_pressure_and_shared_guard(self):
        f=self.f; st=f.session.alert.load(); out=DurableOutbox(f.session.alert,st); scans=[]; calls=[]
        def transport(method,payload):
            calls.append(method)
            if method=='getWebhookInfo': return {'url':''}
            if method=='getUpdates': f.stop.wait(.005); return []
            return {'message_id':payload.get('message_id',len(calls))}
        runtime=IsolatedRuntime(f.session,transport,s.TelegramRejected,pressure_limit=1,journal_reserve=8,shared_cooldown=True,read_rejected_type=s.TelegramReadError)
        def scan(symbol,tf): scans.append(symbol); return item(symbol=symbol,rsi=4)
        with ExitStack() as stack:
            for name,value in {'STATE_FILE':f.runner/'alert_state.json','MANUAL_STATE_FILE':f.runner/'manual_state.json','_alert_checkpoint':f.session.alert,'_signal_outbox':out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':f.stop,'_telegram_stop_event':threading.Event(),'_session_deadline':None,'_active_receiver':None,'_session_publisher':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','TELEGRAM_ALLOWED_USER_ID':123,'MAX_WORKERS':4}.items(): stack.enter_context(patch.object(s,name,value))
            stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=['A-USDT','B-USDT']))
            stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))
            stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=scan))
            stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('unguarded')))
            s._run_session(1,0,st,f.session.manual,fenced_runtime=runtime,max_cycles=1)
            self.assertFalse(s._active_receiver.is_alive()); self.assertEqual(s._metrics.last_cycle['stop_reason'],'dispatch_backpressure')
        self.assertEqual(scans,['A-USDT']); self.assertEqual(st['zones'],{'A-USDT|1h':'long'}); self.assertEqual(out.depth(),0)
        self.assertEqual(calls.count('sendMessage'),2); self.assertEqual(len(f.journal()),4)
    def test_advisory_journal_reserve_blocks_new_scans_without_eviction(self):
        f=self.f; p=f.alert(); self.api('alert',Mock(return_value={'message_id':7}))('sendMessage',p)
        runtime=IsolatedRuntime(f.session,Mock(),s.TelegramRejected,pressure_limit=2,journal_reserve=1)
        with patch('fenced_vault.MAX_JOURNAL',6):
            self.assertEqual(f.store.journal_remaining(f.lease),5)
            self.assertTrue(runtime.journal_admit(1)); self.assertFalse(runtime.journal_admit(2))
        self.assertEqual(len(f.journal()),1)
    def test_transport_cannot_claim_local_deferral_after_exposure(self):
        f=self.f; p=f.alert(); fake=Mock(side_effect=BotCooldownDeferred(3))
        with self.assertRaises(VaultError): self.api('alert',fake)('sendMessage',p)
        self.assertTrue(f.stop.is_set()); self.assertEqual(next(iter(f.journal().values()))['status'],'exposed')
        fake.assert_called_once()
    def test_cooldown_lost_commit_response_stops_without_reissue(self):
        f=self.f; p=f.alert(); fake=Mock(side_effect=s.TelegramRejected(429,5)); save=f.store.record_rejection
        def lost(*args,**kwargs): save(*args,**kwargs); raise TimeoutError('fixture')
        with patch.object(f.store,'record_rejection',side_effect=lost),self.assertRaises(VaultError): self.api('alert',fake)('sendMessage',p)
        self.assertTrue(f.stop.is_set()); self.assertEqual(next(iter(f.journal().values()))['status'],'rejected')
        with self.assertRaises(BotCooldownDeferred): f.store.check_bot_cooldown(f.lease)
        fake.assert_called_once()
    def test_depth_tracks_queue_and_refuses_poisoned_outbox(self):
        f=self.f; st=f.session.alert.load(); out=DurableOutbox(f.session.alert,st)
        self.assertEqual(out.depth(),0); row=out.enqueue(snap()); self.assertEqual(out.depth(),1); out.complete(row['id'],st); self.assertEqual(out.depth(),0)
        out.failed=True
        with self.assertRaises(OutboxError): out.depth()

if __name__=='__main__': unittest.main()
