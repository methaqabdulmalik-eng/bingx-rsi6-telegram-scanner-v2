"""Isolated real PostgreSQL + actual scanner sender + scripted transport."""
from contextlib import ExitStack
from datetime import datetime,timezone
import secrets
import time
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools.admission_tests import s
from tools.postgres_tests import admin,client,KEY
from delta_ledger import GENESIS,LedgerError,canonical,sha
from delivery_state import new_record
from operation_identity import episode,alert_text
from attempt_postgres_ledger import AttemptPostgresLedger
from attempt_dispatch_fixture import ScriptedTransport,SyntheticAttemptDispatch

PRIVATE='123'
VIP='-100456'

class AttemptDispatchTests(unittest.TestCase):
    def setUp(self):
        stack=ExitStack(); self.addCleanup(stack.close)
        self.network=stack.enter_context(patch('requests.sessions.Session.request',side_effect=AssertionError('network forbidden')))
        self.live=stack.enter_context(patch.object(s,'telegram_api_request',side_effect=AssertionError('live forbidden')))
        stack.enter_context(patch.object(s,'session_stopping',return_value=False))
        stack.enter_context(patch.object(s,'_freshness_policy',None))
        stack.enter_context(patch.object(s,'TELEGRAM_CHAT_ID',PRIVATE))
        stack.enter_context(patch.object(s,'TELEGRAM_CHANNEL_ID',VIP))
        self.scope='fixture/'+secrets.token_hex(10)
        self.signer=Ed25519PrivateKey.generate()
        self.v=AttemptPostgresLedger(client,self.scope,KEY,self.signer.public_key(),synthetic_only=True)
        self.v.bootstrap(admin)
        self.pin=self.v.append(GENESIS,dict(kind='claim',epoch=1,token='a'*64,ttl=60000))
        fields=dict(symbol='A-USDT',timeframe='1h',signal_label='LONG',
                    direction='LONG',price='12.3',detected_at=datetime.now(timezone.utc),
                    volume_text='N/A',candle_time=1796392800000,rsi=4,
                    candle_status='Live',detected_monotonic=time.monotonic())
        self.record=new_record('long',fields,[PRIVATE,VIP])
        hashes={d:sha(canonical(dict(chat_id=d,text=alert_text(self.record),parse_mode='HTML')))
                for d in (PRIVATE,VIP)}
        self.pin=self.v.append(self.pin,dict(kind='checkpoint',action='start',epoch=1,
                        token='a'*64,episode=episode(self.record),payloads=hashes))

    def bridge(self,responses,**kw):
        t=ScriptedTransport(responses)
        b=SyntheticAttemptDispatch(self.v,self.pin,self.signer,self.record,t,
                                   reviewed=True,synthetic_only=True,**kw)
        return b,t

    def ack(self,mid):
        return dict(kind='ack',message_id=mid)

    def phases(self,result):
        return {d['chat']:d['attempt']['phase'] for d in result['destinations']}

    def tearDown(self):
        self.network.assert_not_called(); self.live.assert_not_called()

    def test_two_initial_sends_and_duplicate_suppression(self):
        b,t=self.bridge({PRIVATE:[self.ack(101)],VIP:[self.ack(202)]})
        r=b.run()
        self.assertTrue(r['initial_acks_complete'])
        self.assertEqual([p['chat_id'] for p in t.calls],[PRIVATE,VIP])
        self.assertEqual(b.deferred_edits,[(PRIVATE,101),(VIP,202)])
        self.assertTrue(b.run()['initial_acks_complete'])
        self.assertEqual(len(t.calls),2)

    def test_private_unknown_vip_ack(self):
        b,t=self.bridge({PRIVATE:[dict(kind='unknown')],VIP:[self.ack(202)]})
        self.assertEqual(self.phases(b.run()),{PRIVATE:'uncertain',VIP:'acknowledged'})
        b.run()
        self.assertEqual([p['chat_id'] for p in t.calls],[PRIVATE,VIP])

    def test_vip_unknown_private_ack(self):
        b,t=self.bridge({PRIVATE:[self.ack(101)],VIP:[dict(kind='unknown')]})
        self.assertEqual(self.phases(b.run()),{PRIVATE:'acknowledged',VIP:'uncertain'})
        self.assertEqual(len(t.calls),2)

    def test_429_delay_and_independent_fixture_destination(self):
        b,t=self.bridge({PRIVATE:[dict(kind='confirmed_rejection',retry_after=30)],VIP:[self.ack(202)]})
        self.assertEqual(self.phases(b.run()),{PRIVATE:'pending',VIP:'acknowledged'})
        b.run()
        self.assertEqual(len(t.calls),2)

    def test_retry_only_rejected_destination_after_delay(self):
        b,t=self.bridge({PRIVATE:[dict(kind='confirmed_rejection',retry_after=1),self.ack(101)],VIP:[self.ack(202)]})
        r=b.run()
        retry=next(d['attempt']['retry_at_ms'] for d in r['destinations'] if d['chat']==PRIVATE)
        # Simulate advancing the provider clock in this isolated fixture.
        with patch.object(self.v,'_now',return_value=retry+1):
            self.assertTrue(b.run()['initial_acks_complete'])
        self.assertEqual([p['chat_id'] for p in t.calls],[PRIVATE,VIP,PRIVATE])

    def test_storage_failure_before_exposure_stops_both(self):
        b,t=self.bridge({PRIVATE:[self.ack(101)],VIP:[self.ack(202)]})
        with patch.object(self.v,'append',side_effect=LedgerError('write failure')):
            with self.assertRaises(LedgerError): b.run()
        self.assertTrue(b.failed); self.assertEqual(t.calls,[])

    def test_lost_ack_commit_response_stops_second(self):
        b,t=self.bridge({PRIVATE:[self.ack(101)],VIP:[self.ack(202)]})
        original=self.v.append
        def append(pin,cmd):
            result=original(pin,cmd)
            if cmd.get('event_kind')=='ack': raise OSError('lost durable reply')
            return result
        with patch.object(self.v,'append',side_effect=append):
            with self.assertRaises(LedgerError): b.run()
        self.assertTrue(b.failed)
        self.assertEqual([p['chat_id'] for p in t.calls],[PRIVATE])

    def test_invalid_script_stops_without_fabricated_ack(self):
        b,t=self.bridge({PRIVATE:[dict(kind='ack',message_id=0)],VIP:[self.ack(202)]})
        with self.assertRaises(LedgerError): b.run()
        self.assertTrue(b.failed)
        self.assertEqual(self.phases(self.v.inspect(b.pin))[PRIVATE],'exposed')
        self.assertEqual(len(t.calls),1)

    def test_wrong_record_payload_refused(self):
        self.record['snapshot']['price']='99'
        with self.assertRaises(LedgerError): self.bridge({})

    def test_shutdown_before_request(self):
        b,t=self.bridge({PRIVATE:[self.ack(101)],VIP:[self.ack(202)]})
        with patch.object(s,'session_stopping',return_value=True):
            self.assertEqual(self.phases(b.run()),{PRIVATE:'pending',VIP:'pending'})
        self.assertEqual(t.calls,[])

if __name__=='__main__': unittest.main(verbosity=2)
