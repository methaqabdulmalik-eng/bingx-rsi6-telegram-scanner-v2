"""Real isolated PostgreSQL tests for signed attempt evidence; no network."""
import secrets
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from delta_ledger import GENESIS, LedgerError, sha
from postgres_ledger import PostgresLedger
from attempt_replay import operation_id
from attempt_postgres_ledger import AttemptPostgresLedger,evidence_body
from tools.postgres_tests import admin,client,KEY

class AttemptPGTests(unittest.TestCase):
    def setUp(self):
        self.scope='fixture/'+secrets.token_hex(10)
        self.signer=Ed25519PrivateKey.generate()
        self.v=AttemptPostgresLedger(client,self.scope,KEY,self.signer.public_key(),
                                     synthetic_only=True)
        self.v.bootstrap(admin)
        self.pin=self.v.append(GENESIS,dict(kind='claim',epoch=1,token='a'*64,ttl=60000))
        self.pin=self.v.append(self.pin,self.command('start',episode='b'*64,
                              payloads={'123':'c'*64,'-100456':'d'*64}))

    def command(self,action,**kw):
        return dict(kind='checkpoint',action=action,epoch=1,token='a'*64,**kw)

    def event(self,kind,chat='123',**kw):
        with self.v._tx() as cur:
            raw,_=self.v._replay(cur,self.pin)
        s=raw['attempt_state']
        d=next(d for d in s.destinations if d.chat==chat)
        g=d.generation+(kind=='intent')
        cmd=self.command('attempt',event_kind=kind,destination=chat,
                         generation=g,operation=operation_id(s,d,g),
                         payload_sha=d.payload_sha,**kw)
        if kind in ('ack','unknown','confirmed_rejection'):
            cmd['evidence']=sha(b'fixture evidence')
            cmd['signature']=self.signer.sign(evidence_body(self.scope,self.pin,cmd)).hex()
        return cmd

    def send(self,kind,chat='123',**kw):
        self.pin=self.v.append(self.pin,self.event(kind,chat,**kw))

    def exposed(self,chat='123'):
        self.send('intent',chat); self.send('expose',chat)

    def dest(self,chat='123'):
        return next(d for d in self.v.inspect(self.pin)['destinations'] if d['chat']==chat)

    def reject(self,cmd):
        old=self.pin
        with self.assertRaises(LedgerError): self.v.append(old,cmd)
        self.assertEqual(self.pin,old)
        self.v.inspect(old)

    def test_independent_destination_after_unknown(self):
        self.exposed(); self.send('unknown'); self.exposed('-100456')
        self.send('ack','-100456',message_id=77)
        self.assertEqual(self.dest()['attempt']['phase'],'uncertain')
        self.assertEqual(self.dest('-100456')['attempt']['message_id'],77)
        self.reject(self.event('intent'))
        self.assertFalse(self.v.inspect(self.pin)['initial_acks_complete'])

    def test_two_ack_replay_and_no_send_authority(self):
        self.exposed(); self.send('ack',message_id=10)
        self.exposed('-100456'); self.send('ack','-100456',message_id=10)
        reopened=AttemptPostgresLedger(client,self.scope,KEY,self.signer.public_key(),
                                       synthetic_only=True)
        r=reopened.inspect(self.pin)
        self.assertTrue(r['initial_acks_complete'])
        self.assertFalse(r['authorized_to_send'])
        self.reject(self.event('intent'))

    def test_signed_rejection_then_new_generation(self):
        self.exposed(); old=self.dest()['operation']
        self.send('confirmed_rejection',retry_after_ms=0)
        self.send('intent')
        self.assertNotEqual(old,self.dest()['operation'])
        self.assertEqual(self.dest()['attempt']['number'],2)

    def test_retry_delay_enforced(self):
        self.exposed(); self.send('confirmed_rejection',retry_after_ms=30000)
        self.reject(self.event('intent'))

    def test_invalid_signature_does_not_unlock_retry(self):
        self.exposed()
        cmd=self.event('confirmed_rejection',retry_after_ms=0)
        cmd['signature']='0'*128
        self.reject(cmd)
        self.assertEqual(self.dest()['attempt']['phase'],'exposed')

    def test_signature_binds_exact_receipt(self):
        self.exposed()
        cmd=self.event('ack',message_id=7); cmd['message_id']=8
        self.reject(cmd)

    def test_signature_binds_previous_revision(self):
        self.exposed(); cmd=self.event('ack',message_id=7)
        self.send('intent','-100456')
        self.reject(cmd)

    def test_no_duplicate_episode(self):
        self.reject(self.command('start',episode='e'*64,payloads={'123':'c'*64,'-100456':'d'*64}))

    def test_clock_not_client_supplied(self):
        cmd=self.event('intent'); cmd['at']=1
        self.reject(cmd)

    def test_expiry_before_commit_rolls_back(self):
        cmd=self.event('intent')
        expiry=self.v.inspect(self.pin)['expiry']
        with patch.object(self.v,'_now',side_effect=[expiry-1,expiry]):
            with self.assertRaises(LedgerError): self.v.append(self.pin,cmd)
        self.assertEqual(self.dest()['attempt']['phase'],'pending')

    def test_rollback_before_commit(self):
        cmd=self.event('intent')
        def fault(stage,p):
            if stage=='before_commit': raise OSError('fixture crash')
        with self.assertRaises(OSError): self.v.append(self.pin,cmd,_fault=fault)
        self.assertEqual(self.dest()['attempt']['phase'],'pending')

    def test_lost_commit_response_requires_exact_pin(self):
        pins=[]
        def fault(stage,p):
            if stage=='after_commit':
                pins.append(p); raise OSError('fixture lost reply')
        with self.assertRaises(OSError): self.v.append(self.pin,self.event('intent'),_fault=fault)
        with self.assertRaises(LedgerError): self.v.inspect(self.pin)
        self.assertEqual(self.v.inspect(pins[0])['destinations'][1]['attempt']['phase'],'intent')

    def test_wrong_signer_and_legacy_reader_refused(self):
        other=Ed25519PrivateKey.generate()
        for v in (AttemptPostgresLedger(client,self.scope,KEY,other.public_key(),synthetic_only=True),
                  PostgresLedger(client,self.scope,KEY,synthetic_only=True)):
            with self.assertRaises(LedgerError): v.inspect(self.pin)

    def test_ciphertext_tamper_rejected(self):
        self.send('intent')
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('UPDATE f63_candidate.event SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s AND revision=%s',(self.scope,self.pin.revision))
        finally: db.close()
        with self.assertRaises(LedgerError): self.v.inspect(self.pin)

if __name__=='__main__': unittest.main(verbosity=2)
