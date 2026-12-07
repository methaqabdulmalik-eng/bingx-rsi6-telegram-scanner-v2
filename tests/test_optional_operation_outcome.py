"""Pure candidate tests. No Telegram or PostgreSQL access."""
import copy
import unittest
from delta_ledger import LedgerError
from operation_identity import operation_id
from optional_operation_outcome import optional_outcome


class OptionalOutcomeTests(unittest.TestCase):
    scope = 'fixture/optional'

    def alert(self, status='exposed'):
        pi = dict(kind='alert', episode='synthetic', key='A-USDT|1h', destination='123')
        parent = operation_id(self.scope, pi)
        ei = dict(kind='edit', parent=parent, destination='123')
        op = operation_id(self.scope, ei)
        journal = {
            parent: dict(identity=pi, status='acknowledged', receipts=[101], stream='alert',
                         method='sendMessage', payload=dict(chat_id='123', text='synthetic', parse_mode='HTML')),
            op: dict(identity=ei, status=status, stream='alert', method='editMessageText',
                     payload=dict(chat_id='123', message_id=101, text='synthetic edit', parse_mode='HTML')),
        }
        if status in ('ack', 'acknowledged'):
            journal[op]['receipts'] = [101]
        return journal, op, parent

    def manual(self, album=False):
        ids = [9, 10] if album else [9]
        pi = dict(kind='manual', source='123', destination='-100456', ids=ids)
        parent = operation_id(self.scope, pi)
        ei = dict(kind='confirmation', parent=parent, destination='123')
        op = operation_id(self.scope, ei)
        pp = dict(chat_id='-100456', from_chat_id=123)
        pp.update(message_ids=ids) if album else pp.update(message_id=9)
        journal = {
            parent: dict(identity=pi, status='ack', receipts=[201, 202] if album else [201],
                         stream='manual', method='copyMessages' if album else 'copyMessage', payload=pp),
            op: dict(identity=ei, status='exposed', stream='manual', method='sendMessage',
                     payload=dict(chat_id=123, text='✅ Published to VIP. Source message ID(s): '
                                  + ', '.join(map(str, ids)))),
        }
        return journal, op, parent

    def test_edit_unknown_does_not_create_ack(self):
        j, op, _ = self.alert()
        before = copy.deepcopy(j)
        result = optional_outcome(self.scope, j, op)
        self.assertEqual(result['outcome'], 'uncertain')
        self.assertEqual(result['original_receipts'], [101])
        self.assertEqual(j, before)

    def test_unexposed_edit(self):
        j, op, _ = self.alert('intent')
        self.assertEqual(optional_outcome(self.scope, j, op)['outcome'], 'not_exposed')

    def test_acknowledged_edit(self):
        j, op, _ = self.alert('ack')
        self.assertEqual(optional_outcome(self.scope, j, op)['outcome'], 'acknowledged')

    def test_missing_parent_ack(self):
        j, op, parent = self.alert()
        j[parent]['status'] = 'exposed'
        with self.assertRaises(LedgerError):
            optional_outcome(self.scope, j, op)

    def test_mismatched_edit_target(self):
        j, op, _ = self.alert()
        j[op]['payload']['message_id'] = 999
        with self.assertRaises(LedgerError):
            optional_outcome(self.scope, j, op)

    def test_wrong_edit_receipt(self):
        j, op, _ = self.alert('ack')
        j[op]['receipts'] = [999]
        with self.assertRaises(LedgerError):
            optional_outcome(self.scope, j, op)

    def test_original_send_is_not_optional(self):
        j, _, parent = self.alert()
        with self.assertRaises(LedgerError):
            optional_outcome(self.scope, j, parent)

    def test_wrong_scope(self):
        j, op, _ = self.alert()
        with self.assertRaises(LedgerError):
            optional_outcome('wrong-scope', j, op)

    def test_manual_confirmation_unknown_retains_copy_receipt(self):
        for album in (False, True):
            with self.subTest(album=album):
                j, op, parent = self.manual(album)
                result = optional_outcome(self.scope, j, op)
                self.assertEqual(result['outcome'], 'uncertain')
                self.assertEqual(result['original_receipts'], j[parent]['receipts'])

    def test_wrong_manual_confirmation_text(self):
        j, op, _ = self.manual()
        j[op]['payload']['text'] += '10'
        with self.assertRaises(LedgerError):
            optional_outcome(self.scope, j, op)

    def test_unknown_status_cannot_be_claimed_as_ack(self):
        j, op, _ = self.alert('failed')
        with self.assertRaises(LedgerError):
            optional_outcome(self.scope, j, op)

    def test_unacknowledged_row_with_receipts_rejected(self):
        j, op, _ = self.alert()
        j[op]['receipts'] = [101]
        with self.assertRaises(LedgerError):
            optional_outcome(self.scope, j, op)

    def test_evidence_digest_changes_with_exact_row(self):
        j, op, _ = self.alert()
        first = optional_outcome(self.scope, j, op)['evidence_digest']
        j[op]['payload']['text'] = 'changed'
        self.assertNotEqual(first, optional_outcome(self.scope, j, op)['evidence_digest'])


if __name__ == '__main__':
    unittest.main()
