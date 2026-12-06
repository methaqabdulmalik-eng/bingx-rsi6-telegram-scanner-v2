"""F.4.2 offline protected journal capacity and fair pressure rotation."""
import unittest
from unittest.mock import Mock, patch
from scan_engine import ScanReport
from fenced_runtime import IsolatedRuntime, retry_api
import test_fenced_runtime as fixtures

s=fixtures.s

class PressureAuditTests(unittest.TestCase):
    def test_pressure_prioritizes_unattempted_over_dispatch_deferred(self):
        a,b,c=(('A','1h'),('B','1h'),('C','1h'))
        report=ScanReport((a,b,c),results={a:{},b:{}},attempts={a:1,b:1},
                          stop_reason='dispatch_backpressure',dispatch_deferred=(a,))
        self.assertEqual(report.next_priority,(c,a))

    def test_admission_protects_rows_against_manual_publisher(self):
        f=fixtures.RuntimeTests('test_retry_same_id_after_durable_429')
        self.addCleanup(f.doCleanups); f.setUp()
        with patch('fenced_vault.MAX_JOURNAL',4):
            # On the baseline journal_admit is advisory. In F.4.2 use the new
            # explicit protected option if present, keeping this probe runnable
            # on the baseline rather than failing on a missing API.
            import inspect
            kw={'protect_journal':True} if 'protect_journal' in inspect.signature(IsolatedRuntime).parameters else {}
            transport=Mock(return_value={'message_id':7})
            runtime=IsolatedRuntime(f.session,transport,s.TelegramRejected,pressure_limit=1,journal_reserve=0,**kw)
            self.assertTrue(runtime.journal_admit(1))
            pub=f.manual(runtime.manual_api); pub.ingest([fixtures.update(text='fixture')]); pub.run_one()
            transport.assert_not_called()
            self.assertEqual(pub.records['9']['attempts'],0)
            self.assertEqual(f.journal(),{})


class ProtectedRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.RuntimeTests('test_retry_same_id_after_durable_429')
        self.addCleanup(self.f.doCleanups); self.f.setUp()

    def runtime(self, transport, floor=0, limit=2):
        return IsolatedRuntime(self.f.session,transport,s.TelegramRejected,
                               pressure_limit=limit,journal_reserve=floor,protect_journal=True)

    def test_protection_increases_only_and_rejects_conflicting_configuration(self):
        from disaster_recovery import VaultError
        f=self.f
        with patch('fenced_vault.MAX_JOURNAL',9):
            rt=self.runtime(Mock(),floor=1)
            self.assertTrue(rt.journal_admit(2)); pin=f.store.inspect()[0]
            self.assertTrue(rt.journal_admit(1)); self.assertFalse(rt.journal_admit(3))
            self.assertEqual(f.store.inspect()[0],pin)
            self.assertEqual(f.store.alert_capacity_status(f.lease),{'held':8,'manual_floor':1,'confirmation_held':0})
            with self.assertRaises(VaultError): f.store.reserve_alert_capacity(f.lease,4,manual_floor=0)
            self.assertEqual(f.store.inspect()[0],pin)

    def test_protected_reservation_blocks_legacy_bypass(self):
        from disaster_recovery import VaultError
        f=self.f; self.runtime(Mock()); pin=f.store.inspect()[0]
        with self.assertRaises(VaultError):
            f.store.begin(f.lease,'legacy','sendMessage',{'chat_id':'123','text':'fixture'})
        self.assertEqual(f.store.inspect()[0],pin)

    def test_existing_retry_does_not_consume_second_reserved_row(self):
        f=self.f; p=f.alert(); fake=Mock(side_effect=[s.TelegramRejected(429,2),{'message_id':7}])
        rt=self.runtime(fake); self.assertTrue(rt.journal_admit(1))
        with self.assertRaises(s.TelegramRejected): rt.alert_api('sendMessage',p)
        self.assertEqual(f.store.alert_capacity_status(f.lease)['held'],3)
        f.advance(); f.now+=2000; rt.alert_api('sendMessage',p)
        self.assertEqual(f.store.alert_capacity_status(f.lease)['held'],3)
        self.assertEqual(len(f.journal()),1)

    def test_protected_manual_capacity_deferred_without_retry_consumption(self):
        f=self.f; fake=Mock(return_value={'message_id':7})
        with patch('fenced_vault.MAX_JOURNAL',5):
            rt=self.runtime(fake); self.assertTrue(rt.journal_admit(1))
            pub=f.manual(rt.manual_api); pub.ingest([fixtures.update(text='fixture')]); pub.run_one()
            # One unprotected row is insufficient for copy plus confirmation.
            self.assertEqual(pub.records['9']['status'],'pending'); self.assertEqual(pub.records['9']['attempts'],0)
            fake.assert_not_called()
            self.assertEqual(f.store.alert_capacity_status(f.lease)['held'],4)
            self.assertEqual(len(f.journal()),0)
            self.assertFalse(f.stop.is_set())
            p=f.alert(); rt.alert_api('sendMessage',p)
            self.assertEqual(f.store.alert_capacity_status(f.lease)['held'],3)
            self.assertEqual(len(f.journal()),1)

    def test_no_reserved_row_no_alert_transport(self):
        from disaster_recovery import VaultError
        f=self.f; p=f.alert(); fake=Mock(); rt=self.runtime(fake)
        with self.assertRaises(VaultError): rt.alert_api('sendMessage',p)
        fake.assert_not_called(); self.assertEqual(f.journal(),{}); self.assertTrue(f.stop.is_set())

    def test_reservation_race_against_manual_intent_never_overcommits(self):
        from concurrent.futures import ThreadPoolExecutor
        import threading
        from dispatch_control import JournalCapacityDeferred
        f=self.f
        # Persist a real copy intent before racing the two vault transactions.
        pub=f.manual(); pub.ingest([fixtures.update(text='fixture')]); st=f.session.manual.load()
        st['manual']['records']['9']['status']='in_flight'; f.session.manual.save(st)
        payload={'chat_id':'-100456','from_chat_id':123,'message_id':9}
        with patch('fenced_vault.MAX_JOURNAL',4):
            rt=self.runtime(Mock()); barrier=threading.Barrier(2)
            def reserve(): barrier.wait(); return rt.journal_admit(1)
            def begin():
                barrier.wait()
                try: return f.store.begin_logical(f.lease,'manual','copyMessage',payload,f.runner,f.session._anchors,allow_retry=True)
                except JournalCapacityDeferred: return None
            with ThreadPoolExecutor(max_workers=2) as pool:
                a=pool.submit(reserve); b=pool.submit(begin)
                reserved,op=a.result(timeout=5),b.result(timeout=5)
            self.assertNotEqual(reserved,op is not None)
            c=f.store.alert_capacity_status(f.lease)
            self.assertLessEqual(len(f.journal())+c['held']+c['confirmation_held'],4)

    def test_reservation_lost_response_retains_protection(self):
        f=self.f; rt=self.runtime(Mock()); write=f.store.reserve_alert_capacity
        def lost(*a,**kw): write(*a,**kw); raise TimeoutError('fixture')
        with patch.object(f.store,'reserve_alert_capacity',side_effect=lost),self.assertRaises(TimeoutError): rt.journal_admit(1)
        self.assertEqual(f.store.alert_capacity_status(f.lease)['held'],4)
        from disaster_recovery import VaultError
        self.assertTrue(f.stop.is_set())
        with self.assertRaises(VaultError): rt.journal_admit(1)
        self.assertEqual(f.store.alert_capacity_status(f.lease)['held'],4)

    def test_old_owner_reservation_not_authorized_after_handoff(self):
        from disaster_recovery import VaultError
        f=self.f; rt=self.runtime(Mock()); self.assertTrue(rt.journal_admit(1)); f.now+=60000
        pin=f.store.retire_unexposed(f.store.inspect()[0],termination_reviewed=True)
        target=f.root/'replacement'; target.mkdir(); lease,_=f.store.claim(target,pin)
        self.assertIsNone(f.store.alert_capacity_status(lease))
        with self.assertRaises(VaultError): f.store.reserve_alert_capacity(f.lease,4,manual_floor=0)
        self.assertEqual(f.journal(),{})

    def test_capacity_deferral_from_transport_is_ambiguous(self):
        from dispatch_control import JournalCapacityDeferred
        from disaster_recovery import VaultError
        f=self.f; p=f.alert(); fake=Mock(side_effect=JournalCapacityDeferred()); rt=self.runtime(fake); rt.journal_admit(1)
        with self.assertRaises(VaultError): rt.alert_api('sendMessage',p)
        self.assertTrue(f.stop.is_set()); self.assertEqual(next(iter(f.journal().values()))['status'],'exposed')

    def test_replay_capacity_failure_keeps_existing_fifo(self):
        from signal_outbox import DurableOutbox
        from test_signal_outbox import snap
        from disaster_recovery import VaultError
        f=self.f; st=f.session.alert.load(); out=DurableOutbox(f.session.alert,st); out.enqueue(snap())
        with patch('fenced_vault.MAX_JOURNAL',5):
            rt=self.runtime(Mock(),floor=1)
            self.assertTrue(rt.journal_admit(1))
            out.enqueue(snap())
            with self.assertRaises(VaultError): rt.prepare_replay(out.depth())
        self.assertEqual(out.depth(),2); self.assertEqual(len(f.evidence()['checkpoints']['alert_state.json']['signal_outbox']['items']),2)

    def test_actual_scan_cycle_protected_admission_and_receipts(self):
        from contextlib import ExitStack
        from signal_outbox import DurableOutbox
        from monitoring import SessionMetrics
        from recovery_policy import FreshnessPolicy
        from test_delivery_state import item
        f=self.f; st=f.session.alert.load(); out=DurableOutbox(f.session.alert,st); calls=[]
        def transport(method,payload):
            calls.append(method); return {'message_id':payload.get('message_id',len(calls))}
        with patch('fenced_vault.MAX_JOURNAL',8):
            rt=self.runtime(transport,limit=1)
            with ExitStack() as stack:
                for name,value in {'STATE_FILE':f.runner/'alert_state.json','_alert_checkpoint':f.session.alert,'_signal_outbox':out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':f.stop,'_telegram_stop_event':f.stop,'_session_deadline':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','MAX_WORKERS':4,'_metrics':SessionMetrics()}.items(): stack.enter_context(patch.object(s,name,value))
                stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=['A-USDT','B-USDT']))
                stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))
                stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=lambda symbol,tf:item(symbol=symbol,rsi=4)))
                stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('unguarded')))
                args=dict(alert_api=rt.alert_api,pressure_limit=1,journal_admit=rt.journal_admit,journal_prepare=rt.prepare_replay)
                first=s.scan_cycle(st,**args); second=s.scan_cycle(st,priority=first.next_priority,**args)
            self.assertEqual(first.dispatch_counts,{'sent':1}); self.assertEqual(second.dispatch_counts,{'sent':1})
            self.assertEqual(len(f.journal()),8); self.assertEqual(f.store.alert_capacity_status(f.lease)['held'],0)
            self.assertFalse(rt.journal_admit(1))
        self.assertEqual(calls.count('sendMessage'),4); self.assertEqual(out.depth(),0)

    def test_terminal_archive_requires_unowned_exact_head_and_preserves_rows(self):
        from disaster_recovery import VaultError,Receipt
        f=self.f; p=f.alert(); rt=self.runtime(Mock(return_value={'message_id':77})); rt.journal_admit(1); rt.alert_api('sendMessage',p)
        pin=f.store.inspect()[0]
        with self.assertRaises(VaultError): f.store.export_terminal_journal(pin)
        f.now+=60000; pin=f.store.reconcile_expired(pin,termination_reviewed=True)
        before=f.store.inspect(); blob=f.store.export_terminal_journal(pin)
        self.assertEqual(f.store.verify_terminal_journal(pin,blob),before[1]['journal'])
        self.assertEqual(f.store.inspect(),before)
        wrong=Receipt(pin.revision+1,pin.sha256)
        with self.assertRaises(VaultError): f.store.export_terminal_journal(wrong)
        with self.assertRaises(VaultError): f.store.verify_terminal_journal(wrong,blob)
        with self.assertRaises(VaultError): f.store.verify_terminal_journal(pin,blob[:-1]+bytes([blob[-1]^1]))
        self.assertNotIn(b'BingX',blob)
        self.assertEqual(len(f.journal()),1)

    def test_archive_rejects_nonterminal_legacy_and_conflicting_rows(self):
        from journal_archive import seal_terminal_journal,open_terminal_journal
        from disaster_recovery import VaultError
        f=self.f; p=f.alert(); rt=self.runtime(Mock(return_value={'message_id':77})); rt.journal_admit(1); rt.alert_api('sendMessage',p)
        pin=f.store.inspect()[0]; journal=f.journal(); op=next(iter(journal)); row=journal[op]
        blob=seal_terminal_journal(f.store.scope,f.store.key,pin,journal)
        with self.assertRaises(VaultError): open_terminal_journal('other/bot',f.store.key,pin,blob)
        with self.assertRaises(VaultError): open_terminal_journal(f.store.scope,bytes(32),pin,blob)
        for changes in ({'status':'exposed'},{'identity':None},{'settlement_conflict':[1,'x']}):
            with self.assertRaises(VaultError): seal_terminal_journal(f.store.scope,f.store.key,pin,{op:{**row,**changes}})

    def test_manual_confirmation_slot_survives_concurrent_alert_reservation(self):
        f=self.f; calls=[]
        with patch('fenced_vault.MAX_JOURNAL',6):
            def transport(method,payload):
                calls.append(method)
                if method=='copyMessage':
                    self.assertEqual(f.store.alert_capacity_status(f.lease)['confirmation_held'],1)
                    self.assertTrue(rt.journal_admit(1))
                    self.assertFalse(rt.journal_admit(2))
                return {'message_id':len(calls)+70}
            rt=self.runtime(transport); pub=f.manual(rt.manual_api); pub.ingest([fixtures.update(text='fixture')]); pub.run_one()
            self.assertEqual(calls,['copyMessage','sendMessage'])
            self.assertEqual(pub.records['9']['status'],'acknowledged')
            self.assertEqual(f.store.alert_capacity_status(f.lease),{'held':4,'manual_floor':0,'confirmation_held':0})
            self.assertEqual(len(f.journal()),2)

    def test_manual_retry_preserves_confirmation_slot_without_new_reservation(self):
        f=self.f; fake=Mock(side_effect=[s.TelegramRejected(429,3),{'message_id':71},{'message_id':72}])
        with patch('fenced_vault.MAX_JOURNAL',6):
            rt=self.runtime(fake); rt.journal_admit(1); pub=f.manual(rt.manual_api)
            pub.ingest([fixtures.update(text='fixture')]); pub.run_one()
            self.assertEqual(f.store.alert_capacity_status(f.lease)['confirmation_held'],1)
            self.assertEqual(len(f.journal()),1); f.now+=3000; pub.run_one()
            self.assertEqual(f.store.alert_capacity_status(f.lease)['confirmation_held'],0)
            self.assertEqual(fake.call_count,3); self.assertEqual(len(f.journal()),2)

    def test_expiry_during_reservation_does_not_commit(self):
        from disaster_recovery import VaultError
        f=self.f; rt=self.runtime(Mock()); pin=f.store.inspect()[0]; encode=f.store._encode
        def expire(*args):
            result=encode(*args); f.now+=60000; return result
        with patch.object(f.store,'_encode',side_effect=expire),self.assertRaises(VaultError): rt.journal_admit(1)
        self.assertEqual(f.store.inspect()[0],pin)

    def test_archive_retired_rejection_preserves_all_rejection_evidence(self):
        f=self.f; p=f.alert(); rt=self.runtime(Mock(side_effect=s.TelegramRejected(429,2))); rt.journal_admit(1)
        with self.assertRaises(s.TelegramRejected): rt.alert_api('sendMessage',p)
        f.now+=60000; pin=f.store.retire_rejected_epoch(f.store.inspect()[0],termination_reviewed=True,cancel_confirmed=True)
        archive=f.store.export_terminal_journal(pin); rows=f.store.verify_terminal_journal(pin,archive)
        self.assertEqual(rows,f.journal()); row=next(iter(rows.values()))
        self.assertEqual(row['status'],'retired_rejection'); self.assertEqual(row['receipts'],[]); self.assertEqual(len(row['rejections']),1)

    def test_full_runtime_protected_path_first_signal_during_market_scan(self):
        from contextlib import ExitStack
        from signal_outbox import DurableOutbox
        from recovery_policy import FreshnessPolicy
        from test_delivery_state import item
        import threading
        f=self.f; st=f.session.alert.load(); out=DurableOutbox(f.session.alert,st)
        first=threading.Event(); second=threading.Event(); calls=[]; overlap=[]
        def transport(method,payload):
            calls.append(method)
            if method=='getWebhookInfo': return {'url':''}
            if method=='getUpdates': f.stop.wait(.005); return []
            if method=='sendMessage' and not first.is_set():
                first.set(); overlap.append(second.wait(3))
            return {'message_id':payload.get('message_id',len(calls))}
        rt=self.runtime(transport,limit=4)
        def scan(symbol,tf):
            if symbol=='B-USDT': overlap.append(first.wait(3)); second.set()
            return item(symbol=symbol,rsi=4 if symbol=='A-USDT' else 50)
        with ExitStack() as stack:
            for name,value in {'STATE_FILE':f.runner/'alert_state.json','MANUAL_STATE_FILE':f.runner/'manual_state.json','_alert_checkpoint':f.session.alert,'_signal_outbox':out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':f.stop,'_telegram_stop_event':threading.Event(),'_session_deadline':None,'_active_receiver':None,'_session_publisher':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','TELEGRAM_ALLOWED_USER_ID':123,'MAX_WORKERS':1}.items(): stack.enter_context(patch.object(s,name,value))
            stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=['A-USDT','B-USDT']))
            stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))
            stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=scan))
            stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('unguarded')))
            s._run_session(1,0,st,f.session.manual,fenced_runtime=rt,max_cycles=1)
            self.assertFalse(s._active_receiver.is_alive())
        self.assertEqual(overlap,[True,True]); self.assertEqual(calls.count('sendMessage'),2)
        self.assertEqual(len(f.journal()),4); self.assertEqual(out.depth(),0)

    def test_protected_runtime_replay_reserves_before_any_market_call(self):
        from contextlib import ExitStack
        from signal_outbox import DurableOutbox
        from recovery_policy import FreshnessPolicy
        from monitoring import SessionMetrics
        from test_signal_outbox import snap
        from disaster_recovery import VaultError
        f=self.f; st=f.session.alert.load(); out=DurableOutbox(f.session.alert,st); out.enqueue(snap()); out.enqueue(snap())
        transport=Mock()
        with patch('fenced_vault.MAX_JOURNAL',5):
            rt=self.runtime(transport,floor=1)
            with ExitStack() as stack:
                for name,value in {'STATE_FILE':f.runner/'alert_state.json','_alert_checkpoint':f.session.alert,'_signal_outbox':out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':f.stop,'_telegram_stop_event':f.stop,'_session_deadline':None,'_metrics':SessionMetrics()}.items(): stack.enter_context(patch.object(s,name,value))
                market=stack.enter_context(patch.object(s,'get_active_usdt_contracts'))
                with self.assertRaises(VaultError): s.scan_cycle(st,alert_api=rt.alert_api,pressure_limit=2,journal_admit=rt.journal_admit,journal_prepare=rt.prepare_replay)
                market.assert_not_called()
        transport.assert_not_called(); self.assertTrue(f.stop.is_set()); self.assertEqual(out.depth(),2); self.assertEqual(f.journal(),{})

    def test_process_exit_after_reservation_keeps_protection_in_vault(self):
        import subprocess,sys
        f=self.f
        code="""import os,sys
from fenced_vault import FencedVault,Lease
store=FencedVault(sys.argv[1],'fixture/scanner',bytes(range(32)),clock=lambda:10000)
assert store.reserve_alert_capacity(Lease(1,sys.argv[2]),4,manual_floor=0)
os._exit(87)
"""
        proc=subprocess.run([sys.executable,'-c',code,str(f.root/'vault'),f.lease.token],capture_output=True,timeout=15)
        self.assertEqual(proc.returncode,87,proc.stderr)
        self.assertEqual(f.store.alert_capacity_status(f.lease),{'held':4,'manual_floor':0,'confirmation_held':0})
        self.assertEqual(f.journal(),{})
        from disaster_recovery import VaultError
        with self.assertRaises(VaultError): f.store.retire_unexposed(f.store.inspect()[0],termination_reviewed=True)
