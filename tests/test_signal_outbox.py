"""F.1 regression: actual checkpoint files, independent dispatch and local crash recovery."""
import copy
from contextlib import ExitStack
from datetime import datetime, timezone
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

import requests
import signal_outbox as q
from state_store import SessionCheckpoint, StateRecoveryError, backup_path, save_checkpoint, latest
from session_state import initialize, restore, seal
from test_baseline import s
from monitoring import SessionMetrics, private_summary
from test_delivery_state import item


def snap(symbol='A-USDT', rsi=4, price='12.34567890123456789'):
    return dict(symbol=symbol, timeframe='1h', rsi=rsi, signal_price=price,
                detected_at=datetime.now(timezone.utc).isoformat(), detected_monotonic=time.monotonic(),
                candle_time=1796392800000, candle_status='Live', volume_text='500 USDT')


class OutboxTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        initialize(self.root, 123, '-100456')
        self.path = self.root/'alert_state.json'
        self.reopen()

    def reopen(self):
        self.checkpoint = SessionCheckpoint(self.path)
        self.state = self.checkpoint.load()
        self.outbox = q.DurableOutbox(self.checkpoint, self.state)

    def disk(self):
        return SessionCheckpoint(self.path).load()

    def test_legacy_empty_state_accepted_without_implicit_reset(self):
        self.assertEqual(self.outbox.pending(), [])
        self.assertEqual(self.state, {'zones': {}})
        self.assertNotIn(q.KEY, self.disk())

    def test_enqueue_is_durable_before_return_and_snapshot_immutable(self):
        row = snap(); e = self.outbox.enqueue(row)
        row['symbol']='MUTATED'; e['snapshot']['rsi']=99
        disk = self.disk()[q.KEY]['items'][0]
        self.assertEqual(disk['snapshot']['symbol'],'A-USDT')
        self.assertEqual(disk['snapshot']['rsi'],4)
        self.assertEqual(disk['snapshot']['signal_price'],'12.34567890123456789')

    def test_restart_restores_fifo_and_next_id(self):
        self.outbox.enqueue(snap()); self.outbox.enqueue(snap(rsi=50))
        self.reopen(); self.assertEqual([e['id'] for e in self.outbox.pending()],[1,2])
        self.outbox.complete(1,self.state)
        self.assertEqual(self.outbox.enqueue(snap(rsi=99))['id'],3)
        self.reopen(); self.assertEqual([e['id'] for e in self.outbox.pending()],[2,3])

    def test_queue_head_and_receipt_committed_together(self):
        e=self.outbox.enqueue(snap()); self.state['zones']['A-USDT|1h']='long'
        self.outbox.complete(e['id'],self.state)
        self.assertEqual(self.disk()['zones'],{'A-USDT|1h':'long'})
        self.assertEqual(self.disk()[q.KEY]['items'],[])

    def test_enqueue_never_reads_uncommitted_worker_mutations(self):
        self.state['zones']['A-USDT|1h']='long'
        self.outbox.enqueue(snap())
        self.assertEqual(self.disk()['zones'],{})
        self.outbox.save_delivery_state(self.state)
        self.outbox.enqueue(snap('B-USDT'))
        self.assertEqual(self.disk()['zones'],{'A-USDT|1h':'long'})
        self.assertEqual(len(self.disk()[q.KEY]['items']),2)

    def test_commit_preserves_concurrent_enqueue(self):
        self.outbox.enqueue(snap()); self.outbox.enqueue(snap('B-USDT'))
        self.state['zones']['A-USDT|1h']='long'
        self.outbox.save_delivery_state(self.state)
        self.assertEqual(len(self.disk()[q.KEY]['items']),2)
        self.outbox.complete(1,self.state)
        self.assertEqual([e['id'] for e in self.disk()[q.KEY]['items']],[2])

    def test_wrong_ack_order_fails_closed(self):
        self.outbox.enqueue(snap()); self.outbox.enqueue(snap('B-USDT'))
        with self.assertRaises(q.OutboxError): self.outbox.complete(2,self.state)
        self.assertTrue(self.outbox.failed)
        self.assertEqual(len(self.disk()[q.KEY]['items']),2)
        with self.assertRaises(q.OutboxError): self.outbox.enqueue(snap())

    def test_capacity_fails_closed_without_dropping_accepted_entries(self):
        with patch.object(q,'MAX_ITEMS',2):
            self.outbox.enqueue(snap()); self.outbox.enqueue(snap('B-USDT'))
            with self.assertRaisesRegex(q.OutboxError,'capacity'): self.outbox.enqueue(snap('C-USDT'))
            self.assertTrue(self.outbox.failed)
            self.assertEqual(len(self.disk()[q.KEY]['items']),2)

    def test_write_failure_poisoned(self):
        with patch.object(self.checkpoint,'save',side_effect=OSError('disk')):
            with self.assertRaises(OSError): self.outbox.enqueue(snap())
        self.assertTrue(self.outbox.failed)
        self.assertNotIn(q.KEY,self.disk())
        with self.assertRaises(q.OutboxError): self.outbox.save_delivery_state(self.state)

    def test_missing_backup_prevents_acceptance(self):
        backup_path(self.path).unlink()
        with self.assertRaises(StateRecoveryError): self.outbox.enqueue(snap())
        self.assertTrue(self.outbox.failed)
        self.assertFalse(backup_path(self.path).exists())

    def test_invalid_snapshot_fields_rejected(self):
        for key,value in [('rsi',True),('rsi',float('nan')),('rsi',101),('signal_price','0'),('signal_price','Infinity'),('detected_at','2026-01-01'),('detected_monotonic',-1),('symbol','RATS-USDT'),('timeframe','1d'),('candle_time',True),('candle_status','fake'),('volume_text',None)]:
            with self.subTest(key=key,value=value):
                row=snap(); row[key]=value
                with self.assertRaises(q.OutboxError): q.validate_snapshot(row)

    def test_bad_sequence_rejected_by_checkpoint(self):
        self.outbox.enqueue(snap()); self.outbox.enqueue(snap('B-USDT'))
        state=self.disk(); state[q.KEY]['items'][1]['id']=1
        with self.assertRaises(q.OutboxError): save_checkpoint(self.path,state)

    def test_manual_checkpoint_cannot_contain_outbox(self):
        path=self.root/'manual_state.json'; state=SessionCheckpoint(path).load(); state[q.KEY]=q.empty()
        with self.assertRaises(StateRecoveryError): save_checkpoint(path,state)

    def test_monotonic_invalid_across_processes(self):
        e=self.outbox.enqueue(snap()); e['session']='prior-process'
        restored=q.restore_observation(e)
        self.assertIsNone(restored['detected_monotonic'])
        self.assertEqual(restored['detected_at'].isoformat(),e['snapshot']['detected_at'])
        self.assertEqual(restored['volume_text'],'500 USDT')

    def test_encrypted_handoff_retains_queue_and_receipts(self):
        self.outbox.enqueue(snap()); self.state['zones']['PREVIOUS|1h']='short'
        self.outbox.save_delivery_state(self.state)
        blob=seal(self.root,bytes(range(32)),'fixture/scanner',5)
        self.assertNotIn(b'A-USDT',blob)
        target=self.root/'new'; target.mkdir(); restore(target,blob,bytes(range(32)),'fixture/scanner',5)
        state=SessionCheckpoint(target/'alert_state.json').load()
        self.assertEqual(state[q.KEY],self.disk()[q.KEY]); self.assertEqual(state['zones'],self.state['zones'])

    def test_process_exit_after_enqueue_recovers_from_disk(self):
        program='''import json,os,sys\nfrom pathlib import Path\nfrom state_store import SessionCheckpoint,session_lock\nfrom signal_outbox import DurableOutbox\np=Path(sys.argv[1])\nwith session_lock(p.parent/'.scanner-session.lock'):\n c=SessionCheckpoint(p); o=DurableOutbox(c,c.load()); o.enqueue(json.loads(sys.argv[2])); os._exit(27)'''
        import json
        result=subprocess.run([sys.executable,'-c',program,str(self.path),json.dumps(snap())],capture_output=True,timeout=10)
        self.assertEqual(result.returncode,27,result.stderr)
        self.reopen(); self.assertEqual(self.outbox.pending()[0]['snapshot']['symbol'],'A-USDT')
        self.assertIsNone(q.restore_observation(self.outbox.pending()[0])['detected_monotonic'])

    def test_backup_first_interruption_preserves_accepted_or_ambiguous_entry(self):
        from state_store import atomic_write
        def interrupt(path,data):
            if Path(path)==self.path: raise OSError('primary interrupted')
            atomic_write(path,data)
        with patch('state_store.atomic_write',side_effect=interrupt):
            with self.assertRaises(OSError): self.outbox.enqueue(snap())
        self.assertTrue(self.outbox.failed)
        self.reopen(); self.assertEqual(len(self.outbox.pending()),1)


class DispatchOutboxTests(unittest.TestCase):
    def setUp(self):
        self.stack=ExitStack(); self.addCleanup(self.stack.close)
        self.root=Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        initialize(self.root,123,'-100456'); self.path=self.root/'alert_state.json'
        for k,v in {'STATE_FILE':self.path,'MANUAL_STATE_FILE':self.root/'manual_state.json',
                    '_session_stop_event':threading.Event(),'_telegram_stop_event':threading.Event(),
                    '_session_deadline':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456',
                    'MAX_WORKERS':1,'_alert_checkpoint':None,'_signal_outbox':None,'_metrics':SessionMetrics()}.items():
            self.stack.enter_context(patch.object(s,k,v))
        self.stack.enter_context(patch('requests.sessions.Session.request',side_effect=AssertionError('network forbidden')))
        self.symbols=self.stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=[]))
        self.tickers=self.stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))
        self.scan=self.stack.enter_context(patch.object(s,'scan_one_timeframe',side_effect=lambda symbol,tf:item(symbol=symbol)))
        self.api=self.stack.enter_context(patch.object(s,'telegram_api_request',return_value={'message_id':1}))
        self.reopen()

    def reopen(self):
        s._alert_checkpoint=SessionCheckpoint(self.path); self.state=s._alert_checkpoint.load()
        s._signal_outbox=q.DurableOutbox(s._alert_checkpoint,self.state)

    def disk(self): return SessionCheckpoint(self.path).load()
    def queued(self): return self.disk()[q.KEY]['items']
    def sends(self): return [c.args[1] for c in self.api.call_args_list if c.args[0]=='sendMessage']
    def cycle(self): return s.scan_cycle(self.state)

    def test_first_send_starts_before_last_scan_with_real_durable_checkpoint(self):
        first=threading.Event(); last=threading.Event(); observed=[]
        self.symbols.return_value=['A-USDT','B-USDT']
        def api(method,payload):
            if method=='sendMessage' and not first.is_set():
                self.assertEqual(self.queued()[0]['snapshot']['symbol'],'A-USDT')
                first.set(); observed.append(last.wait(3))
            return {'message_id':1}
        def scan(symbol,tf):
            if symbol=='B-USDT':
                observed.append(first.wait(3)); last.set()
            return item(symbol=symbol)
        self.api.side_effect=api; self.scan.side_effect=scan
        report=self.cycle()
        self.assertEqual(observed,[True,True]); self.assertEqual(report.coverage,100)
        self.assertEqual(len(self.sends()),4); self.assertEqual(self.queued(),[])

    def test_replay_pending_before_market_failure(self):
        s._signal_outbox.enqueue(snap()); self.reopen()
        self.symbols.side_effect=RuntimeError('market unavailable')
        with self.assertRaises(RuntimeError): self.cycle()
        self.assertEqual(len(self.sends()),2); self.assertEqual(self.queued(),[])

    def test_replay_old_snapshot_not_new_ticker_or_price(self):
        s._signal_outbox.enqueue(snap(price='12.3456')); self.reopen()
        self.tickers.return_value={'A-USDT':{'quoteVolume':999999}}
        self.cycle(); self.assertIn('12.3456 USDT',self.sends()[0]['text'])
        self.assertIn('500 USDT',self.sends()[0]['text']); self.assertEqual(self.queued(),[])

    def test_stop_after_enqueue_preserves_pending_without_send(self):
        s._signal_outbox.enqueue(snap()); s._session_stop_event.set()
        with self.assertRaises(RuntimeError): self.cycle()
        self.assertEqual(len(self.queued()),1); self.api.assert_not_called()

    def test_stop_during_send_preserves_head_and_known_receipt(self):
        s._signal_outbox.enqueue(snap());
        def api(method,payload):
            s.request_session_stop(); return {'message_id':11}
        self.api.side_effect=api; self.cycle()
        self.assertEqual(len(self.queued()),1)
        self.assertEqual(self.disk()['deliveries']['A-USDT|1h']['destinations']['123']['status'],'acknowledged')
        s._session_stop_event.clear(); s._telegram_stop_event.clear(); self.api.reset_mock(); self.api.side_effect=None
        self.reopen(); self.cycle()
        self.assertEqual([p['chat_id'] for p in self.sends()],['-100456']); self.assertEqual(self.queued(),[])

    def test_ambiguous_send_never_repeated_on_replay(self):
        s._signal_outbox.enqueue(snap());
        def api(method,payload):
            if method=='sendMessage' and payload['chat_id']=='123':
                s.request_session_stop(); raise requests.ReadTimeout('fixture')
            return {'message_id':11}
        self.api.side_effect=api; self.cycle(); self.assertEqual(len(self.queued()),1)
        s._session_stop_event.clear(); s._telegram_stop_event.clear(); self.api.reset_mock(); self.api.side_effect=None
        self.reopen(); self.cycle()
        self.assertEqual([p['chat_id'] for p in self.sends()],['-100456'])
        self.assertEqual(self.disk()['deliveries']['A-USDT|1h']['destinations']['123']['status'],'uncertain')

    def test_acknowledged_zone_survives_crash_before_removing_queue(self):
        s._signal_outbox.enqueue(snap())
        with patch.object(s._signal_outbox,'complete',side_effect=OSError('crash after receipt')):
            with self.assertRaises(q.OutboxError): self.cycle()
        self.assertEqual(len(self.sends()),2); self.assertEqual(len(self.queued()),1)
        self.assertEqual(self.disk()['zones'],{'A-USDT|1h':'long'})
        self.api.reset_mock(); s._session_stop_event.clear(); s._telegram_stop_event.clear()
        self.reopen(); self.cycle(); self.api.assert_not_called(); self.assertEqual(self.queued(),[])

    def test_neutral_and_reversal_replay_in_fifo_order(self):
        for rsi in [4,50,99]: s._signal_outbox.enqueue(snap(rsi=rsi))
        self.reopen(); report=self.cycle()
        self.assertEqual(report.dispatch_counts,{'sent':2,'rearmed':1})
        self.assertEqual(self.state['zones'],{'A-USDT|1h':'short'}); self.assertEqual(self.queued(),[])

    def test_enqueue_disk_failure_never_calls_telegram(self):
        self.symbols.return_value=['A-USDT']
        with patch.object(s._alert_checkpoint,'save',side_effect=OSError('disk full')):
            with self.assertRaises(OSError): self.cycle()
        self.api.assert_not_called(); self.assertTrue(s._session_stop_event.is_set())

    def test_legacy_helper_cannot_ignore_restored_outbox(self):
        s._signal_outbox.enqueue(snap()); state=self.disk(); s._signal_outbox=None
        with self.assertRaises(q.OutboxError): s.scan_cycle(state)
        self.api.assert_not_called()

    def test_no_extra_price_or_volume_requests_for_replay(self):
        s._signal_outbox.enqueue(snap());
        with patch.object(s,'get_latest_price',side_effect=AssertionError('forbidden')) as price:
            self.cycle(); price.assert_not_called()

    def test_process_exit_during_send_recovers_uncertain_destination(self):
        s._signal_outbox.enqueue(snap());
        program='''import os,sys\nfrom pathlib import Path\nimport scanner as s\nfrom state_store import SessionCheckpoint,session_lock\nfrom signal_outbox import DurableOutbox\np=Path(sys.argv[1]); s.STATE_FILE=p; s.TELEGRAM_CHAT_ID='123'; s.TELEGRAM_CHANNEL_ID='-100456'\ns.get_active_usdt_contracts=lambda:[]; s.get_24h_ticker_map=lambda:{}\ndef stop(method,payload):\n if method=='sendMessage': os._exit(29)\n raise AssertionError(method)\ns.telegram_api_request=stop\nwith session_lock(p.parent/'.scanner-session.lock'):\n s._alert_checkpoint=SessionCheckpoint(p); st=s._alert_checkpoint.load(); s._signal_outbox=DurableOutbox(s._alert_checkpoint,st); s.scan_cycle(st)'''
        result=subprocess.run([sys.executable,'-c',program,str(self.path)],capture_output=True,timeout=10)
        self.assertEqual(result.returncode,29,result.stderr)
        self.reopen(); self.assertEqual(self.state['deliveries']['A-USDT|1h']['destinations']['123']['status'],'uncertain')
        self.cycle(); self.assertEqual([p['chat_id'] for p in self.sends()],['-100456'])
        self.assertEqual(self.queued(),[])

    def test_confirmed_failure_retains_retryable_record_after_fifo_commit(self):
        self.symbols.return_value=['A-USDT']
        def api(method,payload):
            if method=='sendMessage' and payload['chat_id']=='-100456':
                raise s.TelegramRejected(429,120)
            return {'message_id':11}
        self.api.side_effect=api; report=self.cycle()
        self.assertEqual(report.dispatch_counts,{'partial_delivery':1})
        self.assertEqual(self.queued(),[])
        record=self.disk()['deliveries']['A-USDT|1h']
        self.assertEqual(record['destinations']['123']['status'],'acknowledged')
        self.assertEqual(record['destinations']['-100456']['status'],'pending')
        self.assertGreater(record['destinations']['-100456']['retry_not_before'],time.time())
        self.reopen(); self.api.reset_mock(); self.cycle(); self.api.assert_not_called()

    def test_outbox_admin_counters(self):
        s._signal_outbox.enqueue(snap()); self.symbols.return_value=['B-USDT']; self.cycle()
        report=s._metrics.snapshot({},0)
        self.assertEqual(report['counts']['outbox_accepted'],1)
        self.assertEqual(report['counts']['outbox_replay_scheduled'],1)
        self.assertEqual(report['counts']['outbox_completed'],2)
        self.assertEqual(report['counts']['outbox_pending_last'],0)
        self.assertIn('Durable observations accepted / replay scheduled / completed: 1 / 1 / 2',private_summary(report))

    def test_main_installs_durable_coordinator_before_session(self):
        s._signal_outbox.enqueue(snap()); s._signal_outbox=None; s._alert_checkpoint=None
        def run(minutes,pause,state,manual):
            self.assertIsInstance(s._signal_outbox,q.DurableOutbox)
            self.assertEqual(len(s._signal_outbox.pending()),1)
            self.assertNotIn(q.KEY,state)
        with patch.object(s,'validate_config'),patch.object(s,'_run_session',side_effect=run) as session:
            s.main(); session.assert_called_once()
        self.assertIsNone(s._signal_outbox); self.assertEqual(len(self.queued()),1)

    def test_incomplete_dispatch_without_delivery_record_is_not_consumed(self):
        s._signal_outbox.enqueue(snap())
        with patch.object(s,'new_record',side_effect=ValueError('fixture bad snapshot')):
            with self.assertRaises(q.OutboxError): self.cycle()
        self.assertTrue(s._session_stop_event.is_set())
        self.assertEqual(len(self.queued()),1)
        self.api.assert_not_called()

    def test_direct_dispatch_cannot_ignore_outbox(self):
        s._signal_outbox.enqueue(snap()); state=self.disk()
        with self.assertRaises(q.OutboxError): s.process_scan_result(state,item(),{})
        self.api.assert_not_called()


if __name__=='__main__': unittest.main()
