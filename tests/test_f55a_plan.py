import copy
import unittest
from journal_compaction_plan import *

SCOPE='fixture/f55a'; PIN={'revision':9,'sha256':'a'*64}; KEY=bytes(range(32))

class PlanTests(unittest.TestCase):
    def setUp(self):
        self.alert={'zones':{},'deliveries':{},'signal_outbox':{'version':1,'next_id':3,'items':[]}}
        self.ident={'kind':'alert','key':'BTC-USDT:1h','episode':'c'*64,'destination':'123'}
        self.op=operation_id(SCOPE,self.ident)
        self.eid={'kind':'edit','parent':self.op,'destination':'123'}
        self.edit=operation_id(SCOPE,self.eid)
        self.head={'version':1,'scope':SCOPE,'owner':None,'epoch':2,'anchors':{},'journal':{
            self.op:{'epoch':1,'identity':self.ident,'method':'sendMessage','payload':{'chat_id':'123','text':'synthetic','parse_mode':'HTML'},'status':'acknowledged','receipts':[21],'settled_anchor':[2,'b'*64]},
            self.edit:{'epoch':1,'identity':self.eid,'method':'editMessageText','payload':{'chat_id':'123','message_id':21,'text':'synthetic edit','parse_mode':'HTML'},'status':'acknowledged','receipts':[21]}}}
        self.anchor()
    def anchor(self): self.head['anchors']['alert_state.json']=[3,digest({'generation':3,'state':self.alert})]
    def plan(self): return build_plan(SCOPE,PIN,self.head,self.alert,reviewed=True,synthetic_only=True)
    def verify(self,blob,key=KEY,pin=PIN): return verify_plan(blob,key,SCOPE,pin,self.head,self.alert,reviewed=True,synthetic_only=True)
    def test_pair(self):
        old=copy.deepcopy(self.head); p=self.plan(); self.assertEqual(p['projected_free_slots'],2); self.assertEqual(p['rows'],old['journal']); self.assertEqual(set(p['tombstones']),{self.op,self.edit}); self.assertEqual(self.head,old)
    def test_no_alias(self):
        p=self.plan(); p['rows'][self.op]['receipts'][0]=9; self.assertEqual(self.head['journal'][self.op]['receipts'],[21])
    def test_roundtrip(self):
        p=self.plan(); self.assertEqual(self.verify(seal_plan(p,KEY)),p)
    def test_wrong_key(self):
        with self.assertRaises(PlanError): self.verify(seal_plan(self.plan(),KEY),bytes(32))
    def test_tamper(self):
        b=seal_plan(self.plan(),KEY)
        with self.assertRaises(PlanError): self.verify(b[:-1]+bytes([b[-1]^1]))
    def test_stale_pin(self):
        with self.assertRaises(PlanError): self.verify(seal_plan(self.plan(),KEY),pin={'revision':10,'sha256':'a'*64})
    def test_changed_head(self):
        b=seal_plan(self.plan(),KEY); self.head['epoch']=3
        with self.assertRaises(PlanError): self.verify(b)
    def test_owner(self):
        self.head['owner']={}
        with self.assertRaises(PlanError): self.plan()
    def test_review_required(self):
        with self.assertRaises(PlanError): build_plan(SCOPE,PIN,self.head,self.alert,synthetic_only=True)
    def test_synthetic_required(self):
        with self.assertRaises(PlanError): build_plan(SCOPE,PIN,self.head,self.alert,reviewed=True)
    def test_pending(self):
        self.alert['signal_outbox']['items']=[{}]; self.anchor()
        with self.assertRaises(PlanError): self.plan()
    def test_bad_anchor(self):
        self.alert['zones']['new']='long'
        with self.assertRaises(PlanError): self.plan()
    def test_quarantine(self):
        self.alert['signal_quarantine']={'blocked':{'k':{}}}; self.anchor()
        with self.assertRaises(PlanError): self.plan()
    def test_active_zone(self):
        self.alert['zones'][self.ident['key']]='long'; self.anchor(); self.assertEqual(self.plan()['projected_free_slots'],0)
    def test_active_delivery(self):
        self.alert['deliveries'][self.ident['key']]={}; self.anchor(); self.assertEqual(self.plan()['projected_free_slots'],0)
    def test_current_epoch(self):
        self.head['epoch']=1; self.assertEqual(self.plan()['projected_free_slots'],0)
    def test_unsettled(self):
        self.head['journal'][self.op].pop('settled_anchor'); self.assertEqual(self.plan()['projected_free_slots'],0)
    def test_uncertain(self):
        self.head['journal'][self.op]['status']='uncertain'
        with self.assertRaises(PlanError): self.plan()
    def test_conflict(self):
        self.head['journal'][self.op]['settlement_conflict']=[3,'b'*64]
        with self.assertRaises(PlanError): self.plan()
    def test_missing_edit(self):
        del self.head['journal'][self.edit]; self.assertEqual(self.plan()['projected_free_slots'],0)
    def test_missing_parent(self):
        del self.head['journal'][self.op]
        with self.assertRaises(PlanError): self.plan()
    def test_mismatched_edit_receipt(self):
        self.head['journal'][self.edit]['receipts']=[22]; self.assertEqual(self.plan()['projected_free_slots'],0)
    def test_manual_retained(self):
        i={'kind':'manual','source':'1','destination':'2','ids':[3]}; op=operation_id(SCOPE,i); self.head['journal'][op]={'identity':i,'epoch':1,'status':'acknowledged','receipts':[4],'method':'copyMessage','payload':{'chat_id':'2','from_chat_id':'1','message_id':3}}; self.assertNotIn(op,self.plan()['rows'])
    def test_rejected_retained(self):
        self.head['journal'][self.op]['status']='retired_rejection'; self.assertEqual(self.plan()['projected_free_slots'],0)
    def test_forged_archive(self):
        p=self.plan(); p['tombstones'].clear()
        with self.assertRaises(PlanError): self.verify(seal_plan(p,KEY))
    def test_duplicate_destination_receipt(self):
        row=copy.deepcopy(self.head['journal'][self.op]); row['identity']['episode']='d'*64; self.head['journal'][operation_id(SCOPE,row['identity'])]=row; self.assertEqual(self.plan()['projected_free_slots'],0)
    def test_future_settled_anchor(self):
        self.head['journal'][self.op]['settled_anchor']=[4,'b'*64]; self.assertEqual(self.plan()['projected_free_slots'],0)
    def test_full_capacity_projection(self):
        original=copy.deepcopy(self.head['journal'][self.op]); edit=copy.deepcopy(self.head['journal'][self.edit]); journal={}
        for n in range(2048):
            row=copy.deepcopy(original); row['identity']['episode']=f'{n:064x}'; row['receipts']=[n+1]; op=operation_id(SCOPE,row['identity']); journal[op]=row
            child=copy.deepcopy(edit); child['identity']['parent']=op; child['receipts']=[n+1]; child['payload']['message_id']=n+1; journal[operation_id(SCOPE,child['identity'])]=child
        self.head['journal']=journal; p=self.plan(); self.assertEqual(p['projected_free_slots'],4096); self.assertEqual(len(self.head['journal']),4096)
        self.assertEqual(len(p['tombstones']),4096)
    def test_over_capacity_rejected(self):
        self.head['journal']={str(i):{} for i in range(4097)}
        with self.assertRaises(PlanError): self.plan()
    def test_no_fifo_schema(self):
        del self.alert['signal_outbox']; self.anchor()
        with self.assertRaises(PlanError): self.plan()

if __name__=='__main__': unittest.main()
