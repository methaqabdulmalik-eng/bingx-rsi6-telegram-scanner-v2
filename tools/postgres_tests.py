"""Real PostgreSQL test-only harness. Run only in isolated fixture container."""
import concurrent.futures
import secrets
import threading
import time
import unittest
from unittest.mock import patch
import psycopg2
from delta_ledger import GENESIS, LedgerError
from postgres_ledger import PostgresLedger

SOCKET='/tmp/f63sock'
KEY=bytes(range(32))
def connect(role):
    return psycopg2.connect(host=SOCKET,dbname='postgres',user=role,connect_timeout=3)
def admin(): return connect('postgres')
def client(): return connect('f63_adapter')
def outsider(): return connect('f63_outsider')

class PostgresTests(unittest.TestCase):
    def setUp(self):
        self.scope='fixture/'+secrets.token_hex(10)
        self.v=PostgresLedger(client,self.scope,KEY,synthetic_only=True)
        self.v.bootstrap(admin)
        self.token='a'*64
    def command(self,kind,**kw):
        return dict(kind=kind,epoch=1,token=self.token,**kw)
    def claim(self,ttl=60000):
        return self.v.append(GENESIS,self.command('claim',ttl=ttl))
    def intent(self,p,op='b'*64):
        return self.v.append(p,self.command('intent',op=op,payload_sha='c'*64))
    def exposed(self,p,op='b'*64):
        return self.v.append(p,self.command('expose',op=op))
    def ack(self,p,op='b'*64):
        return self.v.append(p,self.command('ack',op=op,receipts=[7]))
    def sql_admin(self,sql,args=()):
        with admin() as db:
            with db.cursor() as cur: cur.execute(sql,args)
        db.close()
    def test_actual_server(self):
        with admin() as db:
            with db.cursor() as cur:
                cur.execute('SHOW server_version_num')
                self.assertTrue(160000<=int(cur.fetchone()[0])<170000)
        db.close()
    def test_roundtrip_independent_client(self):
        p=self.ack(self.exposed(self.intent(self.claim())))
        reopened=PostgresLedger(client,self.scope,KEY,synthetic_only=True)
        self.assertEqual(reopened.inspect(p)['operations']['b'*64]['receipts'],[7])
        p=reopened.append(p,self.command('release',reviewed=True))
        self.assertFalse(reopened.inspect(p)['owner'])
    def test_wrong_key_genesis(self):
        with self.assertRaises(LedgerError):
            PostgresLedger(client,self.scope,bytes(32),synthetic_only=True).inspect(GENESIS)
    def test_missing_scope(self):
        with self.assertRaises(LedgerError):
            PostgresLedger(client,'fixture/missing',KEY,synthetic_only=True).inspect(GENESIS)
    def test_duplicate_bootstrap(self):
        with self.assertRaises(psycopg2.Error): self.v.bootstrap(admin)
        self.assertFalse(self.v.inspect(GENESIS)['owner'])
    def test_opt_in(self):
        with self.assertRaises(LedgerError): PostgresLedger(client,self.scope,KEY)
    def test_two_clients_race(self):
        barrier=threading.Barrier(2)
        def race(token):
            v=PostgresLedger(client,self.scope,KEY,synthetic_only=True)
            barrier.wait(timeout=5)
            try: return v.append(GENESIS,dict(kind='claim',epoch=1,token=token,ttl=60000))
            except LedgerError: return None
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            a,b=list(pool.map(race,['a'*64,'d'*64]))
        self.assertEqual(sum(p is not None for p in (a,b)),1)
        self.assertTrue(self.v.inspect(a or b)['owner'])
    def test_stale_pin(self):
        p=self.claim()
        with self.assertRaises(LedgerError): self.v.inspect(GENESIS)
        self.assertTrue(self.v.inspect(p)['owner'])
    def test_duplicate_intent(self):
        p=self.intent(self.claim())
        with self.assertRaises(LedgerError): self.intent(p)
        self.assertEqual(self.v.inspect(p)['operations']['b'*64]['status'],'intent')
    def test_duplicate_exposure(self):
        p=self.exposed(self.intent(self.claim()))
        with self.assertRaises(LedgerError): self.exposed(p)
        self.assertEqual(self.v.inspect(p)['operations']['b'*64]['status'],'exposed')
    def test_unresolved_release(self):
        p=self.exposed(self.intent(self.claim()))
        with self.assertRaises(LedgerError): self.v.append(p,self.command('release',reviewed=True))
    def test_rollback_before_commit(self):
        def fault(stage,p):
            if stage=='before_commit': raise OSError('synthetic lost client')
        with self.assertRaises(OSError): self.v.append(GENESIS,self.command('claim',ttl=60000),_fault=fault)
        self.assertFalse(self.v.inspect(GENESIS)['owner'])
    def test_lost_commit_response(self):
        captured=[]
        def fault(stage,p):
            if stage=='after_commit':
                captured.append(p); raise OSError('synthetic lost reply')
        with self.assertRaises(OSError): self.v.append(GENESIS,self.command('claim',ttl=60000),_fault=fault)
        with self.assertRaises(LedgerError): self.v.inspect(GENESIS)
        self.assertTrue(self.v.inspect(captured[0])['owner'])
    def test_event_tamper(self):
        p=self.claim()
        self.sql_admin("UPDATE f63_candidate.event SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s",(self.scope,))
        with self.assertRaises(LedgerError): self.v.inspect(p)
    def test_event_deletion(self):
        p=self.claim()
        self.sql_admin('DELETE FROM f63_candidate.event WHERE scope=%s',(self.scope,))
        with self.assertRaises(LedgerError): self.v.inspect(p)
    def test_clock_not_client_supplied(self):
        with self.assertRaises(LedgerError): self.v.append(GENESIS,self.command('claim',ttl=60000,at=1))
        p=self.claim()
        now=self.v.inspect(p)['clock']
        self.assertGreater(now,0)
        self.assertLess(abs(now-int(time.time()*1000)),10000)
    def test_expiry_no_takeover(self):
        p=self.claim(1000)
        time.sleep(1.1)
        with self.assertRaises(LedgerError): self.intent(p)
        with self.assertRaises(LedgerError):
            self.v.append(p,dict(kind='claim',epoch=2,token='d'*64,ttl=60000))
        self.assertTrue(self.v.inspect(p)['owner'])
    def test_renew_expiry_during_write(self):
        p=self.claim()
        expiry=self.v.inspect(p)['expiry']
        with patch.object(self.v,'_now',side_effect=[expiry-1,expiry]):
            with self.assertRaises(LedgerError):
                self.v.append(p,self.command('renew',ttl=60000))
        self.assertEqual(self.v.inspect(p)['expiry'],expiry)
    def test_adapter_cannot_delete_or_rewrite_event(self):
        p=self.claim()
        for sql in ('DELETE FROM f63_candidate.event WHERE scope=%s',
                    'UPDATE f63_candidate.event SET digest=digest WHERE scope=%s',
                    'UPDATE f63_candidate.head SET genesis_tag=genesis_tag WHERE scope=%s'):
            db=client()
            try:
                with db.cursor() as cur:
                    with self.assertRaises(psycopg2.errors.InsufficientPrivilege): cur.execute(sql,(self.scope,))
            finally: db.rollback(); db.close()
        self.assertTrue(self.v.inspect(p)['owner'])
    def test_outsider_denied(self):
        db=outsider()
        try:
            with db.cursor() as cur:
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    cur.execute('SELECT * FROM f63_candidate.head')
        finally: db.rollback(); db.close()
    def test_backend_termination_rolls_back(self):
        p=self.claim()
        active=[]
        def tracked():
            db=client(); active.append(db.get_backend_pid()); return db
        v=PostgresLedger(tracked,self.scope,KEY,synthetic_only=True)
        def fault(stage,pin):
            if stage=='before_commit':
                with admin() as db:
                    with db.cursor() as cur:
                        cur.execute('SELECT pg_terminate_backend(%s,5000)',(active[-1],))
                        self.assertTrue(cur.fetchone()[0])
                db.close()
        with self.assertRaises(psycopg2.Error):
            v.append(p,self.command('intent',op='b'*64,payload_sha='c'*64),_fault=fault)
        self.assertEqual(self.v.inspect(p)['operations'],{})
    def test_scope_isolation(self):
        p=self.claim()
        other=PostgresLedger(client,'fixture/'+secrets.token_hex(10),KEY,synthetic_only=True)
        other.bootstrap(admin)
        self.assertFalse(other.inspect(GENESIS)['owner'])
        with self.assertRaises(LedgerError): other.inspect(p)

if __name__=='__main__': unittest.main(verbosity=2)
