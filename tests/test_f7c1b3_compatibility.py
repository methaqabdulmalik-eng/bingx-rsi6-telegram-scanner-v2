"""F.7c.1b.3 compatibility contract against the unchanged legacy entry points.

Offline only. These tests specify the behavior that a future authenticated
ledger adapter must preserve; they do not certify that adapter.
"""
from contextlib import ExitStack
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import requests
from test_baseline import s
from test_delivery_state import item, PRIVATE, CHANNEL, KEY
from test_manual_publisher import update
from manual_publisher import ManualPublisher


class CompatibilityContract(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch('requests.sessions.Session.request',
                                  side_effect=AssertionError('network forbidden')))
        stack.enter_context(patch.object(s, 'telegram_api_request',
                                        side_effect=AssertionError('live Telegram forbidden')))
        stack.enter_context(patch.object(s, 'session_stopping', return_value=False))
        stack.enter_context(patch.object(s, '_freshness_policy', None))
        stack.enter_context(patch.object(s, 'TELEGRAM_CHAT_ID', PRIVATE))
        stack.enter_context(patch.object(s, 'TELEGRAM_CHANNEL_ID', CHANNEL))
        stack.enter_context(patch.object(s, 'save_state'))
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.state = {'zones': {}}
        self.calls = []

    def run_alert(self, api, rsi=4):
        def transport(method, payload):
            self.calls.append((method, str(payload['chat_id'])))
            return api(method, payload)
        return s.process_scan_result(self.state, item(rsi=rsi), {},
                                     alert_api=transport)

    def test_first_edit_failure_preserves_both_sends_and_second_edit(self):
        def api(method, payload):
            dest = str(payload['chat_id'])
            if method == 'editMessageText' and dest == PRIVATE:
                raise requests.ReadTimeout('synthetic lost edit response')
            return {'message_id': 101 if dest == PRIVATE else 202}
        self.assertEqual(self.run_alert(api), 'sent')
        self.assertEqual(self.calls, [('sendMessage', PRIVATE),
                                      ('sendMessage', CHANNEL),
                                      ('editMessageText', PRIVATE),
                                      ('editMessageText', CHANNEL)])
        self.assertEqual(self.state['zones'], {KEY: 'long'})
        self.assertFalse(self.state['deliveries'])
        self.assertEqual(self.run_alert(api), 'duplicate_suppressed')
        self.assertEqual(len(self.calls), 4)

    def test_private_rejection_does_not_prevent_channel_send_or_edit(self):
        def api(method, payload):
            if method == 'sendMessage' and payload['chat_id'] == PRIVATE:
                raise s.TelegramRejected(403)
            return {'message_id': 202}
        self.assertEqual(self.run_alert(api), 'partial_delivery')
        self.assertEqual(self.calls, [('sendMessage', PRIVATE),
                                      ('sendMessage', CHANNEL),
                                      ('editMessageText', CHANNEL)])
        entries = self.state['deliveries'][KEY]['destinations']
        self.assertEqual(entries[PRIVATE]['status'], 'pending')
        self.assertEqual(entries[CHANNEL], {'status': 'acknowledged', 'message_id': 202})
        self.calls.clear()
        self.assertEqual(self.run_alert(lambda m, p: {'message_id': 101}), 'sent')
        self.assertEqual(self.calls, [('sendMessage', PRIVATE), ('editMessageText', PRIVATE)])

    def test_ambiguous_send_preserves_other_destination_and_is_not_retried(self):
        def api(method, payload):
            if method == 'sendMessage' and payload['chat_id'] == PRIVATE:
                raise requests.ReadTimeout('synthetic lost send response')
            return {'message_id': 202}
        self.assertEqual(self.run_alert(api), 'partial_delivery')
        self.assertEqual(self.state['deliveries'][KEY]['destinations'][PRIVATE]['status'],
                         'uncertain')
        self.calls.clear()
        self.assertEqual(self.run_alert(api), 'delivery_uncertain')
        self.assertEqual(self.calls, [])

    def test_neutral_then_reversal_and_duplicate_are_distinct(self):
        api = lambda m, p: {'message_id': 101 if p['chat_id'] == PRIVATE else 202}
        self.assertEqual(self.run_alert(api), 'sent')
        self.assertEqual(self.run_alert(api), 'duplicate_suppressed')
        self.assertEqual(self.run_alert(api, rsi=50), 'rearmed')
        self.assertEqual(self.run_alert(api, rsi=99), 'sent')
        self.assertEqual(self.state['zones'], {KEY: 'short'})
        self.assertEqual(sum(m == 'sendMessage' for m, _ in self.calls), 4)

    def test_manual_confirmation_failure_does_not_recopy(self):
        def api(method, payload):
            self.calls.append((method, str(payload['chat_id'])))
            if method == 'sendMessage':
                raise requests.ReadTimeout('synthetic lost confirmation')
            self.assertEqual(method, 'copyMessage')
            return {'message_id': 303}
        path = self.root / 'manual.json'
        def open_publisher():
            return ManualPublisher(path, 123, CHANNEL, api, s.TelegramRejected,
                                   clock=lambda: 1000)
        publisher = open_publisher()
        self.assertEqual(publisher.ingest([update(mid=9, uid=1)], record_offset=True), 2)
        self.assertTrue(publisher.run_one())
        self.assertEqual(publisher.records['9']['destination_id'], 303)
        publisher = open_publisher()
        self.assertEqual(publisher.ingest([update(mid=9, uid=2)], record_offset=True), 3)
        self.assertFalse(publisher.run_one())
        self.assertEqual(publisher.records['9']['status'], 'acknowledged')
        self.assertEqual(self.calls, [('copyMessage', CHANNEL), ('sendMessage', PRIVATE)])


if __name__ == '__main__':
    unittest.main()
