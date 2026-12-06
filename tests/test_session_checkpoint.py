"""R00.4.1-C strict startup, loss, crash and handoff tests; no live transport."""
import json
import os
import session_state as handoff
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

from state_store import (SessionCheckpoint, StateRecoveryError, atomic_write,
                         backup_path, encoded, save_checkpoint, session_lock)
from session_state import initialize, seal, restore
from manual_publisher import ManualPublisher
from test_baseline import s
from test_delivery_state import item, KEY
from test_manual_publisher import update


class StrictCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.path = self.root / 'alert_state.json'
        self.bak = backup_path(self.path)
        self.old = {'zones': {KEY: 'long'}}
        self.new = {'zones': {KEY: 'short'}}

    def test_no_implicit_bootstrap(self):
        with self.assertRaises(StateRecoveryError): SessionCheckpoint(self.path)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_primary_only_refused_even_if_versioned(self):
        save_checkpoint(self.path, self.old); self.bak.unlink()
        with self.assertRaises(StateRecoveryError): SessionCheckpoint(self.path)
        self.assertFalse(self.bak.exists())

    def test_unversioned_primary_refused(self):
        self.path.write_text(json.dumps(self.old))
        with self.assertRaises(StateRecoveryError): SessionCheckpoint(self.path)

    def test_backup_recovers_missing_primary(self):
        save_checkpoint(self.path, self.old); self.path.unlink()
        self.assertEqual(SessionCheckpoint(self.path).load(), self.old)
        self.assertEqual(self.path.read_bytes(), self.bak.read_bytes())

    def test_backup_recovers_corrupt_primary(self):
        save_checkpoint(self.path, self.old); self.path.write_text('invalid')
        self.assertEqual(SessionCheckpoint(self.path).load(), self.old)
        self.assertEqual(self.path.read_bytes(), self.bak.read_bytes())

    def test_corrupt_backup_refused(self):
        save_checkpoint(self.path, self.old); self.bak.write_text('invalid')
        with self.assertRaises(StateRecoveryError): SessionCheckpoint(self.path)

    def test_incompatible_schema_refused(self):
        save_checkpoint(self.path, self.old)
        data = json.loads(self.bak.read_text()); data['_checkpoint']['schema'] = 2
        self.bak.write_text(json.dumps(data))
        with self.assertRaises(StateRecoveryError): SessionCheckpoint(self.path)

    def test_boolean_schema_refused(self):
        save_checkpoint(self.path, self.old)
        data = json.loads(self.bak.read_text()); data['_checkpoint']['schema'] = True
        self.bak.write_text(json.dumps(data))
        with self.assertRaises(StateRecoveryError): SessionCheckpoint(self.path)

    def test_verified_write_failure_poisoned(self):
        save_checkpoint(self.path, self.old); g = SessionCheckpoint(self.path)
        # A reported successful write must still be checked against its contents.
        with patch('state_store.save_checkpoint', return_value=None), self.assertRaises(StateRecoveryError):
            g.save(self.new)
        self.assertTrue(g.failed)
        self.assertEqual(SessionCheckpoint(self.path).load(), self.old)

    def test_disagreement_refused(self):
        save_checkpoint(self.path, self.old); self.path.write_bytes(encoded(1, self.new))
        with self.assertRaises(StateRecoveryError): SessionCheckpoint(self.path)

    def test_runtime_total_loss_poisoned(self):
        save_checkpoint(self.path, self.old); g = SessionCheckpoint(self.path)
        self.path.unlink(); self.bak.unlink()
        with self.assertRaises(StateRecoveryError): g.save(self.new)
        self.assertTrue(g.failed); self.assertFalse(self.path.exists()); self.assertFalse(self.bak.exists())
        save_checkpoint(self.path, self.old)
        with self.assertRaises(StateRecoveryError): g.save(self.new)

    def test_runtime_missing_backup_never_recreated(self):
        save_checkpoint(self.path, self.old); g = SessionCheckpoint(self.path); self.bak.unlink()
        with self.assertRaises(StateRecoveryError): g.save(self.new)
        self.assertFalse(self.bak.exists())

    def test_runtime_external_generation_change(self):
        save_checkpoint(self.path, self.old); g = SessionCheckpoint(self.path)
        save_checkpoint(self.path, self.new)
        with self.assertRaises(StateRecoveryError): g.load()
        self.assertTrue(g.failed)

    def test_runtime_generation_rollback(self):
        save_checkpoint(self.path, self.old); old = self.path.read_bytes()
        g = SessionCheckpoint(self.path); g.save(self.new)
        atomic_write(self.bak, old); atomic_write(self.path, old)
        with self.assertRaises(StateRecoveryError): g.verify()

    def test_runtime_same_generation_replacement(self):
        save_checkpoint(self.path, self.old); g = SessionCheckpoint(self.path)
        atomic_write(self.bak, encoded(1, self.new)); atomic_write(self.path, encoded(1, self.new))
        with self.assertRaises(StateRecoveryError): g.save(self.old)

    def test_second_write_failure_recovery_on_new_session(self):
        save_checkpoint(self.path, self.old); g = SessionCheckpoint(self.path)
        def interrupted(path, payload):
            if path == self.path: raise OSError('simulated power loss')
            atomic_write(path, payload)
        with patch('state_store.atomic_write', side_effect=interrupted), self.assertRaises(OSError): g.save(self.new)
        self.assertTrue(g.failed)
        with self.assertRaises(StateRecoveryError): g.load()
        self.assertEqual(SessionCheckpoint(self.path).load(), self.new)

    def test_successful_writes_and_restart(self):
        save_checkpoint(self.path, self.old); g = SessionCheckpoint(self.path)
        g.save(self.new); self.assertEqual(g.load(), self.new)
        self.assertEqual(SessionCheckpoint(self.path).load(), self.new)
        self.assertEqual(json.loads(self.path.read_text())['_checkpoint']['generation'], 2)

    def test_lock_blocks_second_session_and_releases(self):
        lock = self.root / '.scanner-session.lock'
        with session_lock(lock):
            with self.assertRaises(StateRecoveryError):
                with session_lock(lock): self.fail('second writer entered')
        with session_lock(lock): self.assertTrue(lock.is_file())

    def test_handoff_cli_obeys_session_lock(self):
        lock = self.root / '.scanner-session.lock'
        env = {'STATE_ENCRYPTION_KEY':bytes(range(32)).hex(),'GITHUB_REPOSITORY':'fixture/scanner',
               'GITHUB_RUN_ID':'1','GITHUB_RUN_ATTEMPT':'1'}
        with session_lock(lock), patch.dict(os.environ,env), patch.object(handoff,'Path',return_value=self.root), \
                patch('sys.argv',['session_state.py','restore']), patch.object(handoff,'Github') as api:
            with self.assertRaises(StateRecoveryError): handoff.main()
            api.assert_not_called()

    def test_lock_rejects_symlink(self):
        self.path.write_text('do not alter')
        lock = self.root / '.scanner-session.lock'; lock.symlink_to(self.path)
        with self.assertRaises(OSError):
            with session_lock(lock): self.fail('symlink lock entered')
        self.assertEqual(self.path.read_text(), 'do not alter')


class StrictScannerTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.alert = self.root / 'alert_state.json'; self.manual = self.root / 'manual_state.json'
        for name, value in {'STATE_FILE':self.alert,'MANUAL_STATE_FILE':self.manual,
                            'TELEGRAM_BOT_TOKEN':'123456789:'+'A'*35,
                            'TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','TELEGRAM_ALLOWED_USER_ID':123,
                            '_session_stop_event':threading.Event(),'_telegram_stop_event':threading.Event(),
                            '_session_deadline':None,'_alert_checkpoint':None,'_session_publisher':None}.items():
            self.stack.enter_context(patch.object(s,name,value))
        self.api = self.stack.enter_context(patch.object(s,'telegram_api_request'))
        self.market = self.stack.enter_context(patch.object(s,'bingx_get'))
        self.receiver = self.stack.enter_context(patch.object(s,'start_telegram_receiver'))
        self.report = self.stack.enter_context(patch.object(s,'publish_session_report'))
        self.stack.enter_context(patch('requests.sessions.Session.request',side_effect=AssertionError('network forbidden')))

    def assert_no_io(self):
        for mock in (self.api,self.market,self.receiver,self.report): mock.assert_not_called()

    def test_direct_start_missing_both_refused(self):
        with self.assertRaises(StateRecoveryError): s.main()
        self.assert_no_io(); self.assertFalse(self.alert.exists()); self.assertFalse(self.manual.exists())

    def test_direct_start_missing_manual_refused(self):
        initialize(self.root,123,'-100456'); self.manual.unlink(); backup_path(self.manual).unlink()
        with self.assertRaises(StateRecoveryError): s.main()
        self.assert_no_io()

    def test_direct_start_missing_alert_refused(self):
        initialize(self.root,123,'-100456'); self.alert.unlink(); backup_path(self.alert).unlink()
        with self.assertRaises(StateRecoveryError): s.main()
        self.assert_no_io()

    def test_direct_start_invalid_manual_schema_refused(self):
        initialize(self.root,123,'-100456'); save_checkpoint(self.manual,{'zones':{}})
        with self.assertRaises(ValueError): s.main()
        self.assert_no_io()

    def test_direct_start_wrong_manual_destination_refused(self):
        initialize(self.root,123,'-100999')
        with self.assertRaises(ValueError): s.main()
        self.assert_no_io()

    def test_direct_start_explicit_bootstrap_accepted(self):
        initialize(self.root,123,'-100456')
        self.receiver.return_value.is_alive.return_value=False
        s._session_stop_event.set()
        s.main()
        self.receiver.assert_called_once(); self.market.assert_not_called(); self.api.assert_not_called()
        self.assertIsNone(s._alert_checkpoint); self.assertIsNone(s._session_publisher)

    def test_manual_primary_loss_refuses_clean_handoff(self):
        initialize(self.root,123,'-100456')
        self.receiver.return_value.is_alive.return_value=False
        def start_receiver():
            self.manual.unlink(); s._session_stop_event.set()
            return self.receiver.return_value
        self.receiver.side_effect=start_receiver
        with self.assertRaises(StateRecoveryError): s.main()
        self.report.assert_not_called(); self.market.assert_not_called(); self.api.assert_not_called()
        self.assertIsNone(s._session_publisher); self.assertFalse(self.manual.exists())

    def test_lost_alert_state_blocks_dispatch_before_transport(self):
        initialize(self.root,123,'-100456'); s._alert_checkpoint=SessionCheckpoint(self.alert)
        state=s.load_state(); self.alert.unlink(); backup_path(self.alert).unlink()
        self.assertEqual(s.process_scan_result(state,item(),{}),'send_failed')
        self.api.assert_not_called(); self.assertTrue(s._session_stop_event.is_set())
        self.assertFalse(self.alert.exists()); self.assertFalse(backup_path(self.alert).exists())

    def test_alert_receipts_suppress_after_strict_restart(self):
        initialize(self.root,123,'-100456'); s._alert_checkpoint=SessionCheckpoint(self.alert)
        self.api.return_value={'message_id':1}
        self.assertEqual(s.process_scan_result(s.load_state(),item(),{}),'sent')
        self.api.reset_mock(); s._alert_checkpoint=SessionCheckpoint(self.alert)
        self.assertEqual(s.process_scan_result(s.load_state(),item(),{}),'duplicate_suppressed')
        self.api.assert_not_called()

    def test_alert_ambiguous_intent_survives_interrupted_write(self):
        initialize(self.root,123,'-100456'); s._alert_checkpoint=SessionCheckpoint(self.alert)
        # First in-flight intent is committed; crash before receipt checkpoint.
        def api(method,payload):
            if method=='sendMessage':
                backup_path(self.alert).unlink()
                return {'message_id':1}
            self.fail('unexpected operation')
        self.api.side_effect=api
        s.process_scan_result(s.load_state(),item(),{})
        self.assertEqual(self.api.call_count,1); self.assertTrue(s._session_stop_event.is_set())
        with self.assertRaises(StateRecoveryError): SessionCheckpoint(self.alert)

    def test_manual_loss_before_copy_refused(self):
        initialize(self.root,123,'-100456')
        p=ManualPublisher(self.manual,123,'-100456',self.api,s.TelegramRejected,checkpoint=SessionCheckpoint(self.manual))
        p.ingest([update()]); self.manual.unlink(); backup_path(self.manual).unlink()
        with self.assertRaises(StateRecoveryError): p.run_one()
        self.api.assert_not_called(); self.assertTrue(p.checkpoint.failed)

    def test_idle_manual_publisher_detects_missing_checkpoint(self):
        initialize(self.root,123,'-100456')
        p=ManualPublisher(self.manual,123,'-100456',self.api,s.TelegramRejected,checkpoint=SessionCheckpoint(self.manual))
        backup_path(self.manual).unlink()
        with self.assertRaises(StateRecoveryError): p.run_one()
        self.api.assert_not_called(); self.assertTrue(p.checkpoint.failed)

    def test_manual_repeated_update_cannot_ack_offset_after_loss(self):
        initialize(self.root,123,'-100456')
        p=ManualPublisher(self.manual,123,'-100456',self.api,s.TelegramRejected,checkpoint=SessionCheckpoint(self.manual))
        p.ingest([update()]); backup_path(self.manual).unlink()
        with self.assertRaises(StateRecoveryError): p.ingest([update(uid=2)])
        self.api.assert_not_called(); self.assertTrue(p.checkpoint.failed)

    def test_encrypted_handoff_retains_manual_and_alert_deduplication(self):
        initialize(self.root,123,'-100456'); s._alert_checkpoint=SessionCheckpoint(self.alert)
        self.api.return_value={'message_id':101}
        self.assertEqual(s.process_scan_result(s.load_state(),item(),{}),'sent')
        p=ManualPublisher(self.manual,123,'-100456',self.api,s.TelegramRejected,checkpoint=SessionCheckpoint(self.manual))
        p.ingest([update()]); self.assertTrue(p.run_one())
        blob=seal(self.root,bytes(range(32)),'fixture/scanner',1)
        target=self.root/'next'; target.mkdir(); restore(target,blob,bytes(range(32)),'fixture/scanner',1)
        self.api.reset_mock(); s.STATE_FILE=target/'alert_state.json'; s._alert_checkpoint=SessionCheckpoint(s.STATE_FILE)
        self.assertEqual(s.process_scan_result(s.load_state(),item(),{}),'duplicate_suppressed')
        path=target/'manual_state.json'
        p=ManualPublisher(path,123,'-100456',self.api,s.TelegramRejected,checkpoint=SessionCheckpoint(path))
        p.ingest([update(uid=2)]); self.assertFalse(p.run_one()); self.api.assert_not_called()


if __name__ == '__main__': unittest.main()
