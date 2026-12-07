"""F.7c.1a exercise actual scanner RSI-6 and scheduler with real PG admission.
No Telegram or BingX network; no dispatch. Existing FIFO implementation used.
"""
from datetime import datetime,timezone
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from delta_ledger import LedgerError
from independent_pin_witness import IndependentPinWitness,WitnessedRecovery
from retirement_ledger import RetirementLedger,signed_registration,ReviewedRetirement
from termination_review import FixtureSupervisor
from admission_checkpoint import AdmissionLedger,AdmissionCheckpoint
from session_state import initialize,NAMES
from signal_outbox import DurableOutbox,KEY,OutboxError
from state_store import latest,save_checkpoint
from tools.postgres_tests import admin,client,KEY as STORE_KEY

with patch.dict(os.environ,{'TELEGRAM_BOT_TOKEN':'TEST_ONLY','TELEGRAM_CHAT_ID':'123','TELEGRAM_CHANNEL_ID':'-100456','TELEGRAM_ALLOWED_USER_ID':'123'},clear=True):
    import scanner as s

def observation(symbol='A-USDT',rsi=4):
    return dict(symbol=symbol,timeframe='1h',rsi=rsi,detected_at=datetime.now(timezone.utc).isoformat(),
                detected_monotonic=time.monotonic(),signal_price='12.3',candle_time=1796392800000,
                candle_status='Live',volume_text='N/A')

class AdmissionTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name); self.root=self.base/'runner'; self.root.mkdir()
        initialize(self.root,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10)
        self.key=Ed25519PrivateKey.generate()
        self.v=AdmissionLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True)
        p=self.v.bootstrap_checkpoint(self.root,admin,reviewed=True)
        self.w=IndependentPinWitness.create(self.base/'pin.db',self.scope,bytes(reversed(range(32))),p,reviewed=True,synthetic_only=True)
        self.c=WitnessedRecovery(self.v,self.w,synthetic_only=True)
        self.proc=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])
        self.addCleanup(self.terminate)
        self.supervisor=FixtureSupervisor(self.proc,self.scope,1,self.key,synthetic_only=True)
        self.claim(60000)
        self.stop=threading.Event()
        self.cp=AdmissionCheckpoint(self.c,self.root,1,'a'*64,stop=self.stop,synthetic_only=True)
        self.out=DurableOutbox(self.cp,self.cp.load())
    def terminate(self):
        if self.proc.poll() is None: self.proc.terminate()
        self.proc.wait(timeout=5)
    def claim(self,ttl):
        proof=signed_registration(self.supervisor,self.w.current(),'a'*64,ttl)
        return self.c.append(self.root,dict(kind='claim',epoch=1,token='a'*64,ttl=ttl,registration=proof))
    def recover(self):
        t=self.base/secrets.token_hex(8); t.mkdir()
        r=self.c.recover(t,reviewed=True)
        self.assertFalse(r['authorized_to_send'])
        return t
    def fixture_scan(self,symbols,limit=8):
        accepted=[]
        stamp=int(time.time()*1000)//3600000*3600000
        def candles(symbol,interval):
            return [dict(close=float(200-i if symbol=='A-USDT' else (100+i if symbol=='B-USDT' else 100)),
                         time=stamp-(99-i)*3600000,status='Live' if i==99 else 'Closed') for i in range(100)]
        def on_result(item):
            accepted.append(self.out.enqueue(s.durable_snapshot(item,{},time.monotonic())))
        with patch.object(s,'get_klines',side_effect=candles),patch.object(s,'telegram_api_request',side_effect=AssertionError('transport forbidden')) as api,patch.object(s,'bingx_get',side_effect=AssertionError('market network forbidden')):
            report=s.scan_pairs([x for x in symbols if x.upper()!='RATS-USDT'],s.TIMEFRAMES,s.scan_one_timeframe,max_workers=2,
                                on_result=on_result,stop_requested=self.stop.is_set,
                                admit=lambda inflight:self.out.depth()+inflight<limit)
            api.assert_not_called()
        return report,accepted
    def test_real_scanner_scheduler_accepts_exact_observations(self):
        report,accepted=self.fixture_scan(['A-USDT','B-USDT','C-USDT','RATS-USDT'])
        self.assertEqual(s.RSI_LENGTH,6)
        self.assertEqual(report.coverage,100)
        self.assertEqual(len(accepted),3)
        by_symbol={e['snapshot']['symbol']:e['snapshot']['rsi'] for e in accepted}
        self.assertEqual(set(by_symbol),{'A-USDT','B-USDT','C-USDT'})
        self.assertEqual([s.get_signal('1h',by_symbol[x])[0] for x in ('A-USDT','B-USDT','C-USDT')],['long','short',None])
        target=self.recover()
        self.assertEqual(latest(target/NAMES[0])[1][KEY]['items'],accepted)
    def test_workspace_loss_preserves_fifo_bytes(self):
        self.fixture_scan(['A-USDT','B-USDT'])
        files={n:(self.root/n).read_bytes() for n in NAMES}
        shutil.rmtree(self.root)
        target=self.recover()
        self.assertEqual({n:(target/n).read_bytes() for n in NAMES},files)
    def test_backpressure_reserves_unaccepted_pairs(self):
        report,accepted=self.fixture_scan(['A-USDT','B-USDT','C-USDT','D-USDT'],limit=2)
        self.assertEqual(len(accepted),2)
        self.assertEqual(report.stop_reason,'dispatch_backpressure')
        self.assertEqual(len(report.unattempted),2)
    def test_admission_does_not_renew_lease(self):
        old=self.v.inspect(self.w.current().ledger)['expiry']
        self.out.enqueue(observation())
        self.assertEqual(self.v.inspect(self.w.current().ledger)['expiry'],old)
    def test_reject_fifo_removal(self):
        self.out.enqueue(observation()); old=self.w.current()
        with self.assertRaises(LedgerError): self.out.complete(1,{'zones':{}})
        self.assertTrue(self.stop.is_set())
        self.assertEqual(self.w.current(),old)
        self.assertEqual(len(latest(self.recover()/NAMES[0])[1][KEY]['items']),1)
    def test_reject_mutation_of_prior_observation(self):
        self.out.enqueue(observation()); old=self.w.current()
        state=self.cp.load(); state[KEY]['items'][0]['snapshot']['rsi']=99
        state[KEY]['items'].append({'id':2,'session':'fixture','snapshot':observation('B-USDT')})
        state[KEY]['next_id']=3
        with self.assertRaises(LedgerError): self.cp.save(state)
        self.assertEqual(self.w.current(),old)
    def test_reject_other_state_change(self):
        old=self.w.current()
        with self.assertRaises(LedgerError): self.out.save_delivery_state({'zones':{'BTC-USDT|1h':'long'}})
        self.assertEqual(self.w.current(),old)
    def test_rats_outbox_rejected(self):
        old=self.w.current()
        with self.assertRaises(OutboxError): self.out.enqueue(observation('RATS-USDT'))
        self.assertEqual(self.w.current(),old)
    def test_stale_workspace_stops(self):
        target=self.recover(); peer=AdmissionCheckpoint(self.c,target,1,'a'*64,stop=threading.Event(),synthetic_only=True)
        self.out.enqueue(observation())
        with self.assertRaises(LedgerError): peer.verify()
        self.assertTrue(peer.failed)
    def test_wrong_token_denied(self):
        with self.assertRaises(LedgerError):
            AdmissionCheckpoint(self.c,self.root,1,'b'*64,stop=threading.Event(),synthetic_only=True)
    def test_unconfirmed_commit_blocks_acceptance(self):
        original=self.c.append
        def fault(stage,pin):
            if stage=='after_commit': raise OSError('synthetic lost reply')
        def append(root,command): return original(root,command,_fault=fault)
        with patch.object(self.c,'append',side_effect=append):
            with self.assertRaises(OSError): self.out.enqueue(observation())
        self.assertTrue(self.out.failed); self.assertTrue(self.stop.is_set())
        with self.assertRaises(LedgerError): self.w.current()
        self.c.reconcile_committed(reviewed=True)
        self.assertEqual(len(latest(self.recover()/NAMES[0])[1][KEY]['items']),1)
    def test_rollback_before_commit_blocks_acceptance(self):
        old=self.w.current(); original=self.c.append
        def fault(stage,pin):
            if stage=='before_commit': raise OSError('synthetic interruption')
        def append(root,command): return original(root,command,_fault=fault)
        with patch.object(self.c,'append',side_effect=append):
            with self.assertRaises(OSError): self.out.enqueue(observation())
        self.assertTrue(self.out.failed); self.assertTrue(self.stop.is_set())
        self.assertEqual(self.w.evidence()[0],old)
        with self.assertRaises(LedgerError): self.c.reconcile_committed(reviewed=True)
    def test_no_transport_or_legacy_bypass(self):
        old=self.w.current()
        with self.assertRaises(LedgerError):
            self.c.append(self.root,dict(kind='expose',epoch=1,token='a'*64,op='b'*64))
        self.assertEqual(self.w.current(),old)
        with self.assertRaises(LedgerError):
            RetirementLedger(client,self.scope,STORE_KEY,self.key.public_key(),synthetic_only=True).inspect(old.ledger)
    def test_manual_checkpoint_mutation_stops(self):
        st=latest(self.root/NAMES[2])[1]; st['manual']['cooldown_until']=99
        save_checkpoint(self.root/NAMES[2],st)
        with self.assertRaises(LedgerError): self.cp.verify()
        self.assertTrue(self.stop.is_set())

if __name__=='__main__': unittest.main(verbosity=2)
