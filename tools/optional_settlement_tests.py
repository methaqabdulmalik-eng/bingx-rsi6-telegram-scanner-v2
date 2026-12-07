"""PostgreSQL fixture for F.7c.1b.3a reviewed completion; no network transport."""
import unittest
from unittest.mock import patch

from tools import settlement_tests as baseline
from alert_dispatch_fixture import _head, _alert_identity, SyntheticAlertDispatch
from delta_ledger import LedgerError
from operation_identity import operation_id, alert_text
from optional_settlement_ledger import OptionalSettlementLedger, complete_optional_head
from session_state import NAMES
from signal_outbox import KEY
from state_store import latest


class OptionalSettlementTests(unittest.TestCase):
    def setUp(self):
        with patch.object(baseline, 'SettlementLedger', OptionalSettlementLedger):
            baseline.SettlementTests.setUp(self)
        self.enqueue = lambda *symbols: baseline.SettlementTests.enqueue(self, *symbols)
        self.dispatch = SyntheticAlertDispatch(self.cp, baseline.s,
            lambda m,p: (_ for _ in ()).throw(AssertionError('transport forbidden')),
            policy=self.policy, synthetic_only=True)

    def finish(self):
        return complete_optional_head(self.cp, reviewed=True, synthetic_only=True)

    def journal(self):
        with self.v._tx() as cur:
            state,_ = self.v._replay(cur,self.cp.pin.ledger)
            return self.v._journal(cur,state)

    def prepare(self, count=2):
        self.enqueue('A-USDT', 'B-USDT')
        for index in range(count):
            raw = self.cp.verify()[1]
            manual = latest(self.root/NAMES[2])[1]
            _,key,record,dests = _head(raw,manual)
            dest = dests[index]
            ident = _alert_identity(key,record,dest)
            op = operation_id(self.scope,ident)
            payload = dict(chat_id=dest,text=alert_text(record),parse_mode='HTML')
            record['destinations'][dest] = {'status':'in_flight'}
            raw.setdefault('deliveries',{})[key] = record
            self.dispatch._commit('intent',raw,stream='alert',method='sendMessage',
                                  payload=payload,identity=ident)
            self.dispatch._commit('expose',op=op)
            raw = self.cp.verify()[1]
            raw['deliveries'][key]['destinations'][dest] = dict(status='acknowledged',message_id=101+index)
            self.dispatch._commit('ack',raw,op=op,receipts=[101+index],
                                   response=dict(message_id=101+index,chat=dict(id=int(dest))))
        self.forbidden.assert_not_called()

    def edit(self, *, expose=False, ack=False):
        raw=self.cp.verify()[1]
        manual=latest(self.root/NAMES[2])[1]
        _,key,record,dests=_head(raw,manual)
        dest=dests[0]
        parent=operation_id(self.scope,_alert_identity(key,record,dest))
        ident=dict(kind='edit',parent=parent,destination=dest)
        op=operation_id(self.scope,ident)
        payload=dict(chat_id=dest,message_id=101,text=alert_text(record),parse_mode='HTML')
        self.dispatch._commit('intent',stream='alert',method='editMessageText',
                              payload=payload,identity=ident)
        if expose: self.dispatch._commit('expose',op=op)
        if ack: self.dispatch._commit('ack',op=op,receipts=[101],
                                      response=dict(message_id=101,chat=dict(id=int(dest))))
        return op

    def assert_consumed(self):
        self.assertEqual(self.finish(),1)
        raw=self.cp.verify()[1]
        self.assertEqual([e['id'] for e in raw[KEY]['items']],[2])
        self.assertEqual(raw['zones'],{'A-USDT|1h':'long'})
        self.assertFalse(raw['deliveries'])
        self.forbidden.assert_not_called()

    def test_no_edits_required(self):
        self.prepare()
        self.assert_consumed()
        self.assertEqual(len(self.journal()),2)

    def test_unexposed_edit_preserved(self):
        self.prepare()
        op=self.edit()
        self.assert_consumed()
        self.assertEqual(self.journal()[op]['status'],'intent')
        target=self.base/'recover'; target.mkdir()
        r=self.c.recover(target,reviewed=True)
        self.assertIn(op,r['unexposed'])
        self.assertFalse(r['authorized_to_send'])

    def test_exposed_edit_unknown_preserved_and_immutable(self):
        self.prepare()
        op=self.edit(expose=True)
        self.assert_consumed()
        self.assertEqual(self.journal()[op]['status'],'exposed')
        target=self.base/'recover'; target.mkdir()
        r=self.c.recover(target,reviewed=True)
        self.assertIn(op,r['uncertain'])
        self.assertFalse(r['authorized_to_send'])
        old=self.w.current()
        with self.assertRaises(LedgerError):
            self.c.append(self.root,dict(kind='ack',epoch=1,token='a'*64,op=op,
                    receipts=[101],response=dict(message_id=101,chat=dict(id=123))))
        self.assertEqual(self.w.current(),old)

    def test_acknowledged_edit_preserved(self):
        self.prepare()
        op=self.edit(expose=True,ack=True)
        self.assert_consumed()
        self.assertEqual(self.journal()[op]['status'],'acknowledged')

    def test_missing_initial_ack_refuses_completion(self):
        self.prepare(count=1)
        old=self.w.current()
        with self.assertRaises(LedgerError):
            self.finish()
        self.assertEqual(self.w.current(),old)

    def test_old_reader_refuses_new_scope(self):
        self.prepare()
        self.assert_consumed()
        from settlement_ledger import SettlementLedger
        old=SettlementLedger(baseline.client,self.scope,baseline.STORE_KEY,
                             self.key.public_key(),synthetic_only=True)
        with self.assertRaises(LedgerError):
            old.inspect(self.w.current().ledger)


if __name__ == '__main__':
    unittest.main(verbosity=2)
