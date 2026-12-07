"""Real isolated PostgreSQL tests for manual receiver admission."""
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools import dynamic_fifo_tests as baseline
from tools.dynamic_fifo_tests import P,V,TOKEN
from tools.admission_tests import observation
from tools.postgres_tests import client,KEY
from delta_ledger import LedgerError,canonical
from manual_admission_ledger import ManualAdmissionLedger,sanitized_updates
from timing_edit_ledger import TimingEditLedger
from attempt_postgres_ledger import evidence_body
from attempt_dispatch_fixture import ScriptedTransport

def update(uid,mid,*,sender=123,chat=123,kind='private',bot=False,album=None):
    m={'message_id':mid,'from':{'id':sender,'is_bot':bot},'chat':{'id':chat,'type':kind},
       'text':'PRIVATE CONTENT NOT TO STORE','photo':[{'file_id':'PRIVATE FILE'}]}
    if album is not None: m['media_group_id']=album
    return {'update_id':uid,'message':m}

class ManualAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.reviewer=Ed25519PrivateKey.generate()
        def factory(connect,scope,key,pub,**kw):
            return ManualAdmissionLedger(connect,scope,key,pub,self.reviewer.public_key(),**kw)
        with patch.object(baseline,'DynamicFifoLedger',side_effect=factory):
            baseline.DynamicTests.setUp(self)
    def tearDown(self): baseline.DynamicTests.tearDown(self)
    add=baseline.DynamicTests.add
    coord=baseline.DynamicTests.coord
    view=baseline.DynamicTests.view

    def ingest(self,updates,**kw):
        self.pin,offset=self.v.ingest_manual(self.pin,TOKEN,self.signer,updates,reviewed=True,**kw)
        return offset
    def manual(self,pin=None):
        return self.v.manual_view(self.pin if pin is None else pin)
    def records(self,pin=None): return self.manual(pin)['state']['manual']['records']

    def test_owner_private_only_and_no_content(self):
        self.assertEqual(self.ingest([update(1,11),update(2,12,sender=456),
            update(3,13,chat=456),update(4,14,kind='group'),update(5,15,bot=True)]),6)
        self.assertEqual(set(self.records()),{'11'})
        self.assertNotIn(b'PRIVATE',canonical(self.manual()))
        self.assertFalse(self.manual()['authorized_to_send'])
        clean=sanitized_updates([update(1,11),update(2,12,sender=456)],123)
        self.assertEqual(clean[1],{'update_id':2})
        self.assertNotIn(b'PRIVATE',canonical(clean))

    def test_album_batch_uses_original_publisher_rules(self):
        self.ingest([update(1,11,album='album-a')])
        self.ingest([update(2,12,album='album-a')])
        rows=self.records()
        self.assertEqual(rows['11']['album'],'album-a')
        self.assertEqual(rows['11']['ready_at'],rows['12']['ready_at'])
        self.assertEqual(rows['11']['status'],'pending')
        self.assertEqual(rows['12']['attempts'],0)

    def test_same_batch_idempotent(self):
        batch=[update(1,11),update(2,12)]
        self.assertEqual(self.ingest(batch),3)
        old=self.pin
        self.assertEqual(self.ingest(list(reversed(batch))),3)
        self.assertEqual(self.pin,old)

    def test_duplicate_source_with_new_update_not_readded(self):
        self.ingest([update(1,11)])
        old=self.records()
        self.assertEqual(self.ingest([update(2,11)]),3)
        self.assertEqual(self.records(),old)

    def test_ignored_batch_still_advances_offset(self):
        self.assertEqual(self.ingest([update(9,99,sender=456)]),10)
        self.assertEqual(self.records(),{})
        self.assertEqual(self.manual()['state']['manual']['receiver_batch']['next_offset'],10)

    def test_stale_mixed_and_duplicate_update_ids_denied(self):
        self.ingest([update(5,11)])
        before=self.manual()
        for batch in ([update(4,12)],[update(5,11),update(6,12)],[update(6,12),update(6,13)]):
            with self.assertRaises(LedgerError): self.ingest(batch)
        self.assertEqual(self.manual(),before)

    def test_wrong_signer_or_changed_signed_metadata_denied(self):
        other=Ed25519PrivateKey.generate()
        with self.assertRaises(LedgerError):
            self.v.ingest_manual(self.pin,TOKEN,other,[update(1,11)],reviewed=True)
        cmd=dict(kind='checkpoint',action='manual_ingest',epoch=1,token=TOKEN,
                 updates=sanitized_updates([update(1,11)],123))
        cmd['signature']=self.signer.sign(evidence_body(self.scope,self.pin,cmd)).hex()
        cmd['updates'][0]['message']['message_id']=12
        with self.assertRaises(LedgerError): self.v.append(self.pin,cmd)

    def test_capacity_atomic_no_offset_advance(self):
        before=self.manual()
        with patch('manual_admission_ledger.MAX_MANUAL_RECORDS',1):
            with self.assertRaises(LedgerError): self.ingest([update(1,11),update(2,12)])
        self.assertEqual(self.manual(),before)

    def test_rollback_preserves_offset_and_records(self):
        before=self.manual()
        def fault(stage,p):
            if stage=='before_commit': raise OSError('fixture rollback')
        with self.assertRaises(OSError): self.ingest([update(1,11)],_fault=fault)
        self.assertEqual(self.manual(),before)

    def test_lost_response_requires_exact_new_pin(self):
        batch=[update(1,11)]; pins=[]
        def fault(stage,p):
            if stage=='after_commit': pins.append(p); raise OSError('lost response')
        with self.assertRaises(OSError): self.ingest(batch,_fault=fault)
        with self.assertRaises(LedgerError): self.manual()
        self.pin=pins[0]; old=self.pin
        self.assertEqual(self.ingest(batch),2)
        self.assertEqual(self.pin,old)

    def test_manual_and_alert_share_scope_without_mutating_receipts(self):
        self.add('a'*64,observation('A-USDT'))
        c=self.coord(); c.advance()
        self.assertEqual(c.ingest_manual(self.signer,[update(1,11)],reviewed=True),2)
        t=ScriptedTransport({P:[dict(kind='ack',message_id=101)],V:[dict(kind='ack',message_id=202)]})
        self.assertTrue(c.dispatch(self.signer,t).run()['initial_acks_complete'])
        c.settle()
        self.assertEqual(self.records(c.pin)['11']['status'],'pending')
        self.assertEqual(set(self.view(c.pin)['history']),{'1'})
        self.assertEqual(len(t.calls),2)

    def test_reopen_and_old_format_refused(self):
        self.ingest([update(1,11)])
        reopened=ManualAdmissionLedger(client,self.scope,KEY,self.signer.public_key(),
                                       self.reviewer.public_key(),synthetic_only=True)
        self.assertEqual(reopened.manual_view(self.pin),self.manual())
        old=TimingEditLedger(client,self.scope,KEY,self.signer.public_key(),self.reviewer.public_key(),synthetic_only=True)
        with self.assertRaises(LedgerError): old.fifo_view(self.pin)

if __name__=='__main__': unittest.main(verbosity=2)
