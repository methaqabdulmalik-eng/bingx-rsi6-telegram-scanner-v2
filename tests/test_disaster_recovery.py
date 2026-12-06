"""Offline disaster simulation and fail-closed freshness gates; no live provider."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from contextlib import ExitStack
from cryptography.exceptions import InvalidTag
from disaster_recovery import ReferenceVault, Receipt, VaultError
from recovery_policy import FreshnessPolicy, FreshnessError, review_recovered
from delivery_state import SESSION_ID, new_record
from signal_outbox import DurableOutbox, KEY
from session_state import initialize
from state_store import SessionCheckpoint, save_checkpoint, session_lock
from test_signal_outbox import snap
from test_delivery_state import item
from test_baseline import s

K=bytes(range(32)); SCOPE='fixture/scanner'

class VaultTests(unittest.TestCase):
    def setUp(self):
        self.base=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.runner=self.base/'runner'; self.runner.mkdir()
        self.external=self.base/'external'; self.external.mkdir()
        self.path=self.external/'state.sqlite'
        initialize(self.runner,123,'-100456')
        self.vault,self.r1=ReferenceVault.create(self.path,SCOPE,K,self.runner)

    def add(self):
        cp=SessionCheckpoint(self.runner/'alert_state.json'); state=cp.load()
        out=DurableOutbox(cp,state); out.enqueue(snap()); state['zones']['OLD-USDT|1h']='long'
        out.save_delivery_state(state)
        cp=SessionCheckpoint(self.runner/'manual_state.json'); state=cp.load()
        state['manual']['records']['9']={'message_id':9,'status':'acknowledged','album':None,'ready_at':0,'attempts':1,'destination_id':99}
        cp.save(state)

    def fresh(self,name='replacement'):
        p=self.base/name; p.mkdir(); return p

    def test_explicit_create_and_authenticated_head(self):
        self.assertEqual(self.vault.head(),self.r1)
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
        with self.assertRaises(FileExistsError): ReferenceVault.create(self.path,SCOPE,K,self.runner)

    def test_destroy_entire_workspace_recover_queue_and_manual_receipt(self):
        self.add(); r2=self.vault.commit(self.runner,self.r1)
        shutil.rmtree(self.runner); self.assertFalse(self.runner.exists())
        root=self.fresh(); self.assertEqual(ReferenceVault(self.path,SCOPE,K).recover(root,r2),r2)
        st=SessionCheckpoint(root/'alert_state.json').load()
        self.assertEqual(st['zones'],{'OLD-USDT|1h':'long'})
        self.assertEqual(st[KEY]['items'][0]['snapshot']['signal_price'],'12.34567890123456789')
        self.assertEqual(SessionCheckpoint(root/'manual_state.json').load()['manual']['records']['9']['destination_id'],99)

    def test_stale_cas_rejected(self):
        self.add(); r2=self.vault.commit(self.runner,self.r1)
        with self.assertRaisesRegex(VaultError,'stale'): self.vault.commit(self.runner,self.r1)
        self.assertEqual(self.vault.head(),r2)

    def test_existing_session_evidence_blocks_recovery(self):
        from cloud_continuity import STARTED
        root=self.fresh(); (root/STARTED).write_text("fixture evidence")
        with self.assertRaises(VaultError): self.vault.recover(root,self.r1)
        self.assertFalse((root/"alert_state.json").exists())

    def test_old_receipt_cannot_restore_new_head(self):
        self.add(); self.vault.commit(self.runner,self.r1); root=self.fresh()
        with self.assertRaises(VaultError): self.vault.recover(root,self.r1)
        self.assertFalse((root/'alert_state.json').exists())

    def test_wrong_digest_rejected(self):
        with self.assertRaises(VaultError): self.vault.recover(self.fresh(),Receipt(1,'f'*64))

    def test_wrong_key_rejected(self):
        with self.assertRaises(InvalidTag): ReferenceVault(self.path,SCOPE,b'x'*32).head()

    def test_wrong_scope_rejected(self):
        with self.assertRaises(VaultError): ReferenceVault(self.path,'fixture/other',K).head()

    def test_tampering_rejected_even_with_recomputed_digest(self):
        import hashlib
        with sqlite3.connect(self.path) as db:
            blob=bytearray(db.execute('SELECT blob FROM head').fetchone()[0]); blob[-1]^=1
            db.execute('UPDATE head SET blob=?,sha=?',(bytes(blob),hashlib.sha256(blob).hexdigest()))
        with self.assertRaises(InvalidTag): self.vault.head()

    def test_missing_vault_not_recreated(self):
        self.path.unlink()
        with self.assertRaises(FileNotFoundError): self.vault.head()
        self.assertFalse(self.path.exists())

    def test_vault_inside_runner_rejected(self):
        with self.assertRaises(VaultError): ReferenceVault.create(self.runner/'bad.sqlite',SCOPE,K,self.runner)

    def test_recover_nonempty_workspace_rejected(self):
        with self.assertRaises(ValueError): self.vault.recover(self.runner,self.r1)

    def test_local_rollback_rejected(self):
        old=self.fresh('old'); self.vault.recover(old,self.r1)
        self.add(); r2=self.vault.commit(self.runner,self.r1)
        with self.assertRaisesRegex(VaultError,'rollback'): self.vault.commit(old,r2)
        self.assertEqual(self.vault.head(),r2)

    def test_equal_generation_divergence_rejected(self):
        other=self.fresh('other'); self.vault.recover(other,self.r1)
        for p,direction in [(self.runner,'long'),(other,'short')]:
            cp=SessionCheckpoint(p/'alert_state.json'); st=cp.load(); st['zones']['X|1h']=direction; cp.save(st)
        r2=self.vault.commit(self.runner,self.r1)
        with self.assertRaisesRegex(VaultError,'divergence'): self.vault.commit(other,r2)

    def test_active_local_lock_blocks_capture(self):
        with session_lock(self.runner/'.scanner-session.lock'):
            with self.assertRaises(ValueError): self.vault.commit(self.runner,self.r1)
        self.assertEqual(self.vault.head(),self.r1)

    def test_crash_before_database_commit_rolls_back(self):
        code='import os,sqlite3,sys; db=sqlite3.connect(sys.argv[1]); db.execute("BEGIN IMMEDIATE"); db.execute("UPDATE head SET revision=99"); os._exit(71)'
        p=subprocess.run([sys.executable,'-c',code,str(self.path)],timeout=10)
        self.assertEqual(p.returncode,71); self.assertEqual(self.vault.head(),self.r1)

    def test_crash_after_commit_lost_response_requires_reconciliation(self):
        self.add()
        code='import os,sys; from disaster_recovery import ReferenceVault,Receipt; v=ReferenceVault(sys.argv[1],"fixture/scanner",bytes(range(32))); v.commit(sys.argv[2],Receipt(1,sys.argv[3])); os._exit(72)'
        p=subprocess.run([sys.executable,'-c',code,str(self.path),str(self.runner),self.r1.sha256],timeout=15)
        self.assertEqual(p.returncode,72)
        shutil.rmtree(self.runner)
        with self.assertRaises(VaultError): self.vault.recover(self.fresh('oldreceipt'),self.r1)
        r2=self.vault.head(); self.assertEqual(r2.revision,2)
        new=self.fresh(); self.vault.recover(new,r2)
        self.assertEqual(len(SessionCheckpoint(new/'alert_state.json').load()[KEY]['items']),1)

    def test_inflight_restores_uncertain_not_pending(self):
        cp=SessionCheckpoint(self.runner/'alert_state.json'); st=cp.load()
        f=dict(symbol='X-USDT',timeframe='1h',direction='LONG',price=1,rsi=4,detected_at=datetime.now(timezone.utc),detected_monotonic=time.monotonic(),volume_text='N/A',candle_time=0,candle_status='Live')
        rec=new_record('long',f,['123','-100456']); rec['destinations']['123']={'status':'acknowledged','message_id':1}; rec['destinations']['-100456']={'status':'in_flight'}
        st['deliveries']={'X-USDT|1h':rec}; cp.save(st); r=self.vault.commit(self.runner,self.r1)
        shutil.rmtree(self.runner); root=self.fresh(); self.vault.recover(root,r)
        d=SessionCheckpoint(root/'alert_state.json').load()['deliveries']['X-USDT|1h']['destinations']
        self.assertEqual(d['123']['message_id'],1); self.assertEqual(d['-100456']['status'],'uncertain')

    def test_uncommitted_local_change_not_recoverable_after_workspace_loss(self):
        self.add(); shutil.rmtree(self.runner); root=self.fresh(); self.vault.recover(root,self.r1)
        self.assertNotIn(KEY,SessionCheckpoint(root/'alert_state.json').load())

    def test_unresolved_window_refuses_recovery_after_workspace_loss(self):
        r2=self.vault.arm_uncertain(self.r1)
        self.assertEqual(self.vault.status(),(r2,'unsafe'))
        shutil.rmtree(self.runner)
        for i,r in enumerate([self.r1,r2]):
            target=self.fresh('blocked'+str(i))
            with self.assertRaises(VaultError): self.vault.recover(target,r)
            self.assertFalse((target/'alert_state.json').exists())

    def test_unresolved_window_cannot_be_cleared_by_snapshot(self):
        r2=self.vault.arm_uncertain(self.r1)
        self.add()
        with self.assertRaisesRegex(VaultError,'Unresolved'): self.vault.commit(self.runner,r2)
        with self.assertRaises(VaultError): self.vault.arm_uncertain(r2)
        self.assertEqual(self.vault.status(),(r2,'unsafe'))

    def test_tampered_phase_fails_authentication(self):
        self.vault.arm_uncertain(self.r1)
        with sqlite3.connect(self.path) as db: db.execute("UPDATE head SET phase='clean'")
        with self.assertRaises(InvalidTag): self.vault.head()

    def test_stale_arm_rejected(self):
        self.add(); r2=self.vault.commit(self.runner,self.r1)
        with self.assertRaises(VaultError): self.vault.arm_uncertain(self.r1)
        self.assertEqual(self.vault.status(),(r2,'clean'))

    def test_unsafe_marker_survives_process_death(self):
        code='import os,sys; from disaster_recovery import ReferenceVault,Receipt; v=ReferenceVault(sys.argv[1],"fixture/scanner",bytes(range(32))); v.arm_uncertain(Receipt(1,sys.argv[2])); os._exit(73)'
        p=subprocess.run([sys.executable,'-c',code,str(self.path),self.r1.sha256],timeout=15)
        self.assertEqual(p.returncode,73)
        shutil.rmtree(self.runner); r2,phase=self.vault.status(); self.assertEqual(phase,'unsafe')
        with self.assertRaises(VaultError): self.vault.recover(self.fresh(),r2)


class FreshnessTests(unittest.TestCase):
    def setUp(self):
        self.now=datetime.now(timezone.utc); self.mono=time.monotonic()
        self.p=FreshnessPolicy(120,clock=lambda:self.now,mono=lambda:self.mono)
        self.row=snap(); self.row['detected_at']=self.now.isoformat(); self.row['detected_monotonic']=self.mono

    def test_fresh_same_process_passes(self): self.p.check(self.row,SESSION_ID)
    def test_cross_session_rejected_even_if_recent(self):
        with self.assertRaises(FreshnessError): self.p.check(self.row,'prior')
    def test_wall_expiry_rejected(self):
        self.row['detected_at']=(self.now-timedelta(seconds=121)).isoformat()
        with self.assertRaises(FreshnessError): self.p.check(self.row,SESSION_ID)
    def test_monotonic_expiry_despite_wall_clock(self):
        self.row['detected_monotonic']=self.mono-121
        with self.assertRaises(FreshnessError): self.p.check(self.row,SESSION_ID)
    def test_exact_boundary_accepted(self):
        self.row['detected_at']=(self.now-timedelta(seconds=120)).isoformat(); self.p.check(self.row,SESSION_ID)
    def test_future_wall_rejected(self):
        self.row['detected_at']=(self.now+timedelta(seconds=1)).isoformat()
        with self.assertRaises(FreshnessError): self.p.check(self.row,SESSION_ID)
    def test_future_monotonic_rejected(self):
        self.row['detected_monotonic']=self.mono+1
        with self.assertRaises(FreshnessError): self.p.check(self.row,SESSION_ID)
    def test_missing_monotonic_rejected(self):
        self.row['detected_monotonic']=None
        with self.assertRaises(FreshnessError): self.p.check(self.row,SESSION_ID)
    def test_invalid_limits_rejected(self):
        for n in [0,-1,True,float('nan'),3601]:
            with self.subTest(n=n),self.assertRaises(ValueError): FreshnessPolicy(n)
    def current(self,**kw):
        return {**self.row,'candle_count':100,**kw}
    def test_review_matching_zone_never_authorizes_send(self):
        self.assertEqual(review_recovered(self.row,self.current(),active=True,now=self.now),'same_zone_review_required')
    def test_review_reversal(self):
        self.assertEqual(review_recovered(self.row,self.current(rsi=99),active=True,now=self.now),'zone_changed')
    def test_review_delisted(self):
        self.assertEqual(review_recovered(self.row,self.current(),active=False,now=self.now),'contract_not_active')
    def test_review_invalid_market(self):
        for row in [None,self.current(candle_count=99),self.current(candle_status='Unknown'),self.current(symbol='OTHER'),self.current(candle_time=0)]:
            self.assertEqual(review_recovered(self.row,row,active=True,now=self.now),'unverified_market')
    def test_preflight_old_pending_record(self):
        state={'deliveries':{'x':{'session':'prior','snapshot':self.row,'destinations':{'123':{'status':'pending'}}}}}
        with self.assertRaises(FreshnessError): self.p.preflight([],state)
    def test_preflight_uncertain_receipt_preserved(self):
        state={'deliveries':{'x':{'session':'prior','snapshot':self.row,'destinations':{'123':{'status':'uncertain'}}}}}
        with self.assertRaises(FreshnessError): self.p.preflight([],state)
        self.assertEqual(state['deliveries']['x']['destinations']['123']['status'],'uncertain')

class ScannerFreshnessTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.root=Path(stack.enter_context(tempfile.TemporaryDirectory())); initialize(self.root,123,'-100456')
        self.path=self.root/'alert_state.json'; cp=SessionCheckpoint(self.path); self.state=cp.load()
        self.out=DurableOutbox(cp,self.state)
        for name,value in {'STATE_FILE':self.path,'MANUAL_STATE_FILE':self.root/'manual_state.json','_alert_checkpoint':cp,'_signal_outbox':self.out,'_freshness_policy':FreshnessPolicy(),'_session_stop_event':threading.Event(),'_telegram_stop_event':threading.Event(),'_session_deadline':None,'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456'}.items():
            stack.enter_context(patch.object(s,name,value))
        self.api=stack.enter_context(patch.object(s,'telegram_api_request',return_value={'message_id':11}))
        self.market=stack.enter_context(patch.object(s,'get_active_usdt_contracts',return_value=[]))
        stack.enter_context(patch.object(s,'get_24h_ticker_map',return_value={}))
        stack.enter_context(patch('requests.sessions.Session.request',side_effect=AssertionError('network forbidden')))

    def test_expired_fifo_head_preserved_no_send(self):
        self.out.enqueue(snap()); s._freshness_policy=FreshnessPolicy(.000001)
        with self.assertRaises(ValueError): s.scan_cycle(self.state)
        self.api.assert_not_called(); self.assertEqual(len(SessionCheckpoint(self.path).load()[KEY]['items']),1)

    def test_recovered_queue_main_blocks_before_any_session_io(self):
        self.out.enqueue(snap()); cp=SessionCheckpoint(self.path); st=cp.load(); st[KEY]['items'][0]['session']='prior'; cp.save(st)
        with patch.object(s,'validate_config'),patch.object(s,'_run_session') as run:
            with self.assertRaises(FreshnessError): s.main()
            run.assert_not_called()
        self.api.assert_not_called(); self.market.assert_not_called()
        self.assertEqual(len(SessionCheckpoint(self.path).load()[KEY]['items']),1)

    def test_fresh_dispatch_allowed(self):
        self.out.enqueue(snap()); report=s.scan_cycle(self.state)
        self.assertEqual(report.dispatch_counts,{'sent':1}); self.assertEqual(len([c for c in self.api.call_args_list if c.args[0]=='sendMessage']),2)

    def test_expiry_between_intent_and_transport_keeps_pending(self):
        self.out.enqueue(snap()); original=s._freshness_policy.check; count=0
        def check(*args):
            nonlocal count
            count+=1
            if count==3: raise FreshnessError('fixture expiry after intent')
            return original(*args)
        with patch.object(s._freshness_policy,'check',side_effect=check):
            with self.assertRaises(ValueError): s.scan_cycle(self.state)
        self.api.assert_not_called(); st=SessionCheckpoint(self.path).load()
        self.assertEqual(len(st[KEY]['items']),1)
        self.assertEqual(st['deliveries']['A-USDT|1h']['destinations']['123']['status'],'pending')

    def test_expiry_between_destinations_preserves_first_receipt(self):
        self.out.enqueue(snap()); original=s._freshness_policy.check; count=0
        def check(*args):
            nonlocal count
            count+=1
            if count==4: raise FreshnessError('second destination expired')
            return original(*args)
        with patch.object(s._freshness_policy,'check',side_effect=check):
            with self.assertRaises(ValueError): s.scan_cycle(self.state)
        st=SessionCheckpoint(self.path).load(); r=st['deliveries']['A-USDT|1h']['destinations']
        self.assertEqual(r['123']['status'],'acknowledged'); self.assertEqual(r['-100456']['status'],'pending')
        self.assertEqual(len(st[KEY]['items']),1)
        self.assertEqual(len([c for c in self.api.call_args_list if c.args[0]=='sendMessage']),1)

    def test_stop_during_intent_save_prevents_first_transport(self):
        self.out.enqueue(snap())
        original=self.out.save_delivery_state
        def save(state):
            original(state)
            if state.get('deliveries', {}).get('A-USDT|1h', {}).get('destinations', {}).get('123', {}).get('status') == 'in_flight':
                s.request_session_stop()
        with patch.object(self.out,'save_delivery_state',side_effect=save):
            s.scan_cycle(self.state)
        self.api.assert_not_called()
        st=SessionCheckpoint(self.path).load()
        self.assertEqual(len(st[KEY]['items']),1)
        self.assertEqual(st['deliveries']['A-USDT|1h']['destinations']['123']['status'],'pending')

    def test_stop_during_second_intent_preserves_first_receipt(self):
        self.out.enqueue(snap())
        original=self.out.save_delivery_state
        def save(state):
            original(state)
            if state.get('deliveries', {}).get('A-USDT|1h', {}).get('destinations', {}).get('-100456', {}).get('status') == 'in_flight':
                s.request_session_stop()
        with patch.object(self.out,'save_delivery_state',side_effect=save):
            s.scan_cycle(self.state)
        sends=[c.args[1]['chat_id'] for c in self.api.call_args_list if c.args[0]=='sendMessage']
        self.assertEqual(sends,['123'])
        st=SessionCheckpoint(self.path).load()
        self.assertEqual(len(st[KEY]['items']),1)
        d=st['deliveries']['A-USDT|1h']['destinations']
        self.assertEqual(d['123']['status'],'acknowledged')
        self.assertEqual(d['-100456']['status'],'pending')

    def test_expired_delivery_evidence_survives_neutral_observation(self):
        self._expired_record_test(50)

    def test_expired_delivery_evidence_survives_reversal_observation(self):
        self._expired_record_test(99)

    def _expired_record_test(self,rsi):
        now=datetime.now(timezone.utc)
        f=dict(symbol='A-USDT',timeframe='1h',direction='LONG',price=1,rsi=4,detected_at=now-timedelta(seconds=121),detected_monotonic=time.monotonic()-121,volume_text='N/A',candle_time=0,candle_status='Live',signal_label='LONG')
        rec=new_record('long',f,['123','-100456'])
        rec['destinations']['123']={'status':'acknowledged','message_id':11}
        rec['destinations']['-100456']={'status':'uncertain'}
        self.state['deliveries']={'A-USDT|1h':rec}
        self.out.save_delivery_state(self.state)
        self.out.enqueue(snap(rsi=rsi))
        with self.assertRaises(FreshnessError):
            s.process_scan_result(self.state,item(symbol='A-USDT',rsi=rsi),{})
        self.api.assert_not_called()
        st=SessionCheckpoint(self.path).load()
        self.assertEqual(st['deliveries']['A-USDT|1h'],rec)
        self.assertEqual(len(st[KEY]['items']),1)

    def test_independent_dispatch_with_freshness_policy(self):
        first=threading.Event(); last=threading.Event(); observed=[]
        self.market.return_value=['A-USDT','B-USDT']
        def api(method,payload):
            if method=='sendMessage' and not first.is_set():
                first.set(); observed.append(last.wait(3))
            return {'message_id':11}
        def scan(symbol,tf):
            if symbol=='B-USDT':
                observed.append(first.wait(3)); last.set()
            return item(symbol=symbol)
        self.api.side_effect=api
        with patch.object(s,'MAX_WORKERS',1),patch.object(s,'scan_one_timeframe',side_effect=scan):
            report=s.scan_cycle(self.state)
        self.assertEqual(observed,[True,True]); self.assertEqual(report.coverage,100)
        self.assertEqual(report.dispatch_counts,{'sent':2})

if __name__=='__main__': unittest.main()
