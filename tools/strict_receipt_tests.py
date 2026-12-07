"""F.6.4c.2 real PostgreSQL, independent witness and exact checkpoint receipts."""
from datetime import datetime,timezone
from pathlib import Path
import secrets
import shutil
import tempfile
import time
import unittest
from delta_ledger import LedgerError
from delivery_state import new_record
from operation_identity import alert_text,episode,operation_id
from strict_receipt_ledger import StrictReceiptLedger
from independent_pin_witness import IndependentPinWitness,WitnessedRecovery
from owned_checkpoint_ledger import OwnedCheckpointLedger
from session_state import initialize
from state_store import latest,save_checkpoint
from tools.postgres_tests import admin,client,KEY

class StrictReceiptTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name); self.root=self.base/'runner'; self.root.mkdir()
        initialize(self.root,123,'-100456')
        self.scope='fixture/'+secrets.token_hex(10)
        self.v=StrictReceiptLedger(client,self.scope,KEY,synthetic_only=True)
        genesis=self.v.bootstrap_checkpoint(self.root,admin,reviewed=True)
        self.w=IndependentPinWitness.create(self.base/'pin.db',self.scope,bytes(reversed(range(32))),genesis,reviewed=True,synthetic_only=True)
        self.c=WitnessedRecovery(self.v,self.w,synthetic_only=True)
        self.add('claim',ttl=60000)
    def add(self,kind,**kw):
        return self.c.append(self.root,dict(kind=kind,epoch=1,token='a'*64,**kw))
    def load(self,name): return latest(self.root/name)[1]
    def save(self,name,state): save_checkpoint(self.root/name,state)
    def alert(self,dest='123'):
        f=dict(symbol='A-USDT',timeframe='1h',direction='LONG',price='12.3',rsi=4,
               detected_at=datetime.now(timezone.utc),detected_monotonic=time.monotonic(),volume_text='N/A',candle_time=0,candle_status='Live')
        r=new_record('long',f,['123','-100456']); r['destinations'][dest]['status']='in_flight'
        state=self.load('alert_state.json'); state['deliveries']={'A-USDT|1h':r}; self.save('alert_state.json',state)
        return dict(kind='alert',episode=episode(r),key='A-USDT|1h',destination=dest),dict(chat_id=dest,text=alert_text(r),parse_mode='HTML')
    def intent(self,ident,payload,stream='alert',method='sendMessage'):
        self.add('intent',stream=stream,method=method,identity=ident,payload=payload)
        return operation_id(self.scope,ident)
    def expose(self,op): self.add('expose',op=op)
    def alert_ack(self,dest='123',mid=7):
        st=self.load('alert_state.json')
        st['deliveries']['A-USDT|1h']['destinations'][dest]=dict(status='acknowledged',message_id=mid)
        self.save('alert_state.json',st)
    def ack(self,op,mid=7,dest='123'):
        return self.add('ack',op=op,receipts=[mid],response=dict(message_id=mid,chat=dict(id=int(dest))))
    def recover(self):
        t=self.base/secrets.token_hex(8); t.mkdir()
        return self.c.recover(t,reviewed=True)
    def test_exact_alert_and_workspace_loss(self):
        ident,p=self.alert(); op=self.intent(ident,p); self.expose(op)
        self.alert_ack(); self.ack(op); shutil.rmtree(self.root)
        r=self.recover(); self.assertEqual(r['operations'][op]['receipts'],[7])
        self.assertFalse(r['authorized_to_send'])
    def test_changed_payload_rejected(self):
        ident,p=self.alert(); p['text']='changed'; old=self.w.current()
        with self.assertRaises(LedgerError): self.intent(ident,p)
        self.assertEqual(self.w.current(),old)
    def test_wrong_destination_rejected(self):
        ident,p=self.alert(); p['chat_id']='-100456'
        with self.assertRaises(LedgerError): self.intent(ident,p)
    def test_wrong_episode_rejected(self):
        ident,p=self.alert(); ident['episode']='c'*64
        with self.assertRaises(LedgerError): self.intent(ident,p)
    def test_no_checkpoint_ack_rejected(self):
        ident,p=self.alert(); op=self.intent(ident,p); self.expose(op)
        old=self.w.current()
        with self.assertRaises(LedgerError): self.ack(op)
        self.assertEqual(self.w.current(),old)
        self.assertEqual(self.recover()['uncertain'],[op])
    def test_conflicting_checkpoint_ack(self):
        ident,p=self.alert(); op=self.intent(ident,p); self.expose(op); self.alert_ack(mid=8)
        with self.assertRaises(LedgerError): self.ack(op)
        self.assertEqual(self.recover()['uncertain'],[op])
    def test_wrong_chat_response(self):
        ident,p=self.alert(); op=self.intent(ident,p); self.expose(op); self.alert_ack()
        with self.assertRaises(LedgerError): self.ack(op,dest='-100456')
    def test_receipt_response_mismatch(self):
        ident,p=self.alert(); op=self.intent(ident,p); self.expose(op); self.alert_ack()
        with self.assertRaises(LedgerError):
            self.add('ack',op=op,receipts=[7],response=dict(message_id=8,chat=dict(id=123)))
    def test_two_destinations_same_message_id(self):
        ident,p=self.alert(); op=self.intent(ident,p); self.expose(op); self.alert_ack(); self.ack(op)
        st=self.load('alert_state.json'); r=st['deliveries']['A-USDT|1h']; r['destinations']['-100456']['status']='in_flight'
        self.save('alert_state.json',st)
        ident={**ident,'destination':'-100456'}; op2=self.intent(ident,{**p,'chat_id':'-100456'})
        self.expose(op2); self.alert_ack('-100456'); self.ack(op2,dest='-100456')
        self.assertEqual(set(self.recover()['acknowledged']),{op,op2})
    def test_invented_checkpoint_ack(self):
        self.alert(); self.alert_ack()
        with self.assertRaises(LedgerError): self.add('renew',ttl=60000)
    def test_manual_batch_exact_order(self):
        st=self.load('manual_state.json')
        for i in (9,10): st['manual']['records'][str(i)]=dict(message_id=i,album='fixture',ready_at=0,attempts=1,status='in_flight')
        self.save('manual_state.json',st)
        ident=dict(kind='manual',source='123',destination='-100456',ids=[9,10])
        op=self.intent(ident,dict(chat_id='-100456',from_chat_id=123,message_ids=[9,10]),'manual','copyMessages')
        self.expose(op)
        st=self.load('manual_state.json')
        for i,mid in ((9,51),(10,52)): st['manual']['records'][str(i)].update(status='acknowledged',destination_id=mid)
        self.save('manual_state.json',st)
        with self.assertRaises(LedgerError):
            self.add('ack',op=op,receipts=[52,51],response=[dict(message_id=52),dict(message_id=51)])
        with self.assertRaises(LedgerError):
            self.add('ack',op=op,receipts=[51],response=[dict(message_id=51)])
        self.add('ack',op=op,receipts=[51,52],response=[dict(message_id=51),dict(message_id=52)])
        self.assertEqual(self.recover()['operations'][op]['receipts'],[51,52])
    def test_edit_exact_parent_receipt(self):
        ident,p=self.alert(); op=self.intent(ident,p); self.expose(op); self.alert_ack(); self.ack(op)
        edit=dict(kind='edit',parent=op,destination='123')
        ep=self.intent(edit,{**p,'text':'timing','message_id':7},method='editMessageText')
        self.expose(ep)
        with self.assertRaises(LedgerError): self.ack(ep,mid=8)
        self.ack(ep)
        self.assertEqual(set(self.recover()['acknowledged']),{op,ep})
    def test_tampered_binding(self):
        ident,p=self.alert(); op=self.intent(ident,p)
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('UPDATE f63_candidate.operation_binding SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s AND op=%s',(self.scope,op))
        finally: db.close()
        with self.assertRaises(LedgerError): self.recover()
    def test_legacy_refused(self):
        v=OwnedCheckpointLedger(client,self.scope,KEY,synthetic_only=True)
        with self.assertRaises(LedgerError): v.inspect(self.w.current().ledger)
    def test_no_retirement_of_ack_record(self):
        ident,p=self.alert(); op=self.intent(ident,p); self.expose(op); self.alert_ack(); self.ack(op)
        st=self.load('alert_state.json'); st.pop('deliveries'); self.save('alert_state.json',st)
        with self.assertRaises(LedgerError): self.add('renew',ttl=60000)
        self.assertIn(op,self.recover()['acknowledged'])

if __name__=='__main__': unittest.main(verbosity=2)
