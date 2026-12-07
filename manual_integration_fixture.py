"""F.7c.1b.3b bounded synthetic manual publisher integration.
Trusted injected updates/results, no polling offset or live transport.
Exact append-only source records and durable ACK before API return.
"""
import copy
import hashlib
import hmac
import json
import math
import time
import threading
from delta_ledger import LedgerError,canonical
from postgres_checkpoint import PostgresCheckpoint,SnapshotPin
from independent_delivery_fixture import IndependentDeliveryLedger
from admission_checkpoint import AdmissionCheckpoint,AdmissionLedger
from strict_receipt_ledger import StrictReceiptLedger,_verify
from postgres_ledger import PostgresLedger
from operation_identity import operation_id,resolve
from manual_publisher import ManualPublisher,positive_int,finite
from state_store import SessionCheckpoint,latest
from session_state import NAMES
from fenced_vault import _payload,_receipts

def _sanitize(updates):
    if not isinstance(updates,list) or len(updates)>100: raise LedgerError('bounded fixture updates required')
    out=[]
    for u in updates:
        if not isinstance(u,dict) or not positive_int(u.get('update_id')) or u['update_id']>=2**63-1:
            raise LedgerError('invalid update ID')
        item={'update_id':u['update_id']}
        msg=u.get('message')
        if isinstance(msg,dict):
            m={}
            for k in ('message_id','media_group_id'):
                v=msg.get(k)
                if type(v) is int or (isinstance(v,str) and len(v)<=128): m[k]=v
            for k,fields in (('from',('id','is_bot')),('chat',('id','type'))):
                obj=msg.get(k)
                if isinstance(obj,dict):
                    m[k]={f:obj[f] for f in fields if f in obj and (type(obj[f]) in (int,bool) or isinstance(obj[f],str) and len(obj[f])<=128)}
            item['message']=m
        out.append(item)
    return out

class _MemoryCheckpoint:
    def __init__(self,raw): self.raw=copy.deepcopy(raw)
    def load(self): return copy.deepcopy(self.raw)
    def verify(self): return 1,self.load(),False
    def save(self,state): self.raw=copy.deepcopy(state)

def _publisher(raw,now):
    if any(r['status']=='in_flight' for r in raw['manual']['records'].values()):
        raise LedgerError('manual in-flight evidence requires review')
    m=raw['manual']; cp=_MemoryCheckpoint(raw)
    return ManualPublisher('fixture',m['owner'],m['channel'],lambda *a:None,RuntimeError,
                           clock=lambda:now,checkpoint=cp)

def _ingest_plan(raw,updates,now,*,record_offset=False):
    if not finite(now) or _sanitize(updates)!=updates:
        raise LedgerError('invalid sanitized ingestion')
    pub=_publisher(raw,now)
    if record_offset and len({u['update_id'] for u in updates})!=len(updates):
        raise LedgerError('duplicate update identifiers')
    pub.ingest(updates,record_offset=record_offset)
    return pub.state

def _intent_plan(raw,identity,payload,method,now):
    pub=_publisher(raw,now)
    keys=pub._next_batch()
    ids=[int(k) for k in keys]
    if not ids: raise LedgerError('no ready manual batch')
    m=raw['manual']
    expected=dict(kind='manual',source=str(m['owner']),destination=m['channel'],ids=ids)
    p=dict(chat_id=m['channel'],from_chat_id=m['owner'])
    p.update(message_id=ids[0]) if len(ids)==1 else p.update(message_ids=ids)
    if identity!=expected or payload!=p or method!=('copyMessage' if len(ids)==1 else 'copyMessages'):
        raise LedgerError('exact next manual batch required')
    state=copy.deepcopy(raw)
    for k in keys:
        r=state['manual']['records'][k]; r['status']='in_flight'; r['attempts']+=1
    return state

class ManualIntegrationLedger(IndependentDeliveryLedger):
    record_offset=False
    def __init__(self,connect,scope,key,supervisor_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,supervisor_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3b manual publishing',hashlib.sha256).digest()
        self.checkpoint=PostgresCheckpoint(self,synthetic_only=True)
        self.binding_key=hmac.new(self.key,b'operation binding',hashlib.sha256).digest()
    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F.7c.1b.3b genesis',self.scope]),hashlib.sha256).hexdigest()
    def _aad(self,rev,previous):
        return canonical(['F.7c.1b.3b manual publishing',self.scope,rev,previous])
    def _verify_historical_alert(self,cps,subset):
        # Historical alert proof has only alert operations. Current manual
        # records are checked against the complete retained manual journal.
        isolated=copy.deepcopy(cps)
        isolated[NAMES[2]]['manual']['records']={}
        _verify(self.scope,isolated,subset)
    def _apply_event(self,state,event,previous):
        if event.get('kind')=='manual_ingest':
            if set(event)!={'kind','at','epoch','token','updates','stamp'} or not finite(event['stamp']) or _sanitize(event['updates'])!=event['updates']:
                raise LedgerError('invalid manual admission event')
            return AdmissionLedger._apply_event(self,state,dict(kind='checkpoint',at=event['at'],epoch=event['epoch'],token=event['token']),previous)
        return super()._apply_event(state,event,previous)
    def append_checkpoint(self,root,expected,command,*,_fault=None,_prepare=None):
        if not isinstance(expected,SnapshotPin) or not isinstance(command,dict):
            raise LedgerError('exact manual command required')
        cmd=json.loads(canonical(command)); kind=cmd.get('kind')
        manual=kind=='manual_ingest' or kind=='intent' and cmd.get('stream')=='manual'
        if kind in ('ack','expose'):
            with self._tx() as cur:
                old_state,_=self._replay(cur,expected.ledger)
                row=self._journal(cur,old_state).get(cmd.get('op'),{})
                manual=row.get('stream')=='manual'
        if not manual: return super().append_checkpoint(root,expected,cmd,_fault=_fault,_prepare=_prepare)
        def validate(cur,old,new):
            before=self._read_pair(cur,expected); after=self._read_pair(cur,new)
            if old!=expected.ledger or canonical(before[NAMES[0]])!=canonical(after[NAMES[0]]):
                raise LedgerError('manual transaction cannot alter alert state')
            bg,raw=before[NAMES[2]]; ag,actual=after[NAMES[2]]
            result=copy.deepcopy(raw); change=False
            state,_=PostgresLedger._replay(self,cur,new.ledger); journal=self._journal(cur,state)
            if kind=='manual_ingest':
                if cmd['stamp']>self._now(cur)/1000+1: raise LedgerError('future ingestion clock')
                result=_ingest_plan(raw,cmd['updates'],cmd['stamp'],record_offset=self.record_offset)
                change=canonical(result)!=canonical(raw)
                if not change: raise LedgerError('no-op ingestion not journaled')
            elif kind=='intent':
                ident=cmd['identity']; p=cmd['payload']; method=cmd['method']
                if ident.get('kind')=='manual':
                    result=_intent_plan(raw,ident,p,method,self._now(cur)/1000)
                    change=True
                elif ident.get('kind')=='confirmation':
                    prior={op:r for op,r in journal.items() if op!=operation_id(self.scope,ident)}
                    if resolve('manual',method,p,{NAMES[0]:before[NAMES[0]][1],NAMES[2]:raw},prior)!=ident:
                        raise LedgerError('exact parent confirmation required')
                else: raise LedgerError('unsupported manual intent')
            elif kind=='ack':
                row=journal[cmd['op']]; ident=row['identity']
                if ident['kind']=='manual':
                    if len(cmd['receipts'])!=len(ident['ids']): raise LedgerError('partial manual result')
                    for mid,receipt in zip(ident['ids'],cmd['receipts']):
                        r=result['manual']['records'][str(mid)]
                        if r['status']!='in_flight': raise LedgerError('exact in-flight manual record required')
                        r.update(status='acknowledged',destination_id=receipt)
                    change=True
                elif ident['kind']!='confirmation': raise LedgerError('unsupported manual ACK')
            if ag!=bg+int(change) or canonical(result)!=canonical(actual):
                raise LedgerError('manual checkpoint transition mismatch')
        return StrictReceiptLedger.append_checkpoint(self,root,expected,cmd,_fault=_fault,_prepare=_prepare,_validate=validate)

class SyntheticManualRuntime:
    """Single trusted caller. Actual ManualPublisher ingestion/run_one.
    No automatic retries or replay of in-flight/uncertain operations.
    """
    def __init__(self,checkpoint,transport,rejected_type,*,clock=time.time,synthetic_only=False):
        if (synthetic_only is not True or not isinstance(checkpoint,AdmissionCheckpoint)
                or not isinstance(checkpoint.ledger,ManualIntegrationLedger) or not callable(transport)):
            raise LedgerError('explicit synthetic manual runtime required')
        self.cp=checkpoint; self.transport=transport; self.clock=clock
        self.path=checkpoint.root/NAMES[2]; self.local=SessionCheckpoint(self.path)
        self._ingest=None; self._pending=None; self._lock=threading.Lock()
        raw=self.verify()[1]
        if any(r['status'] in ('in_flight','uncertain') for r in raw['manual']['records'].values()):
            raise LedgerError('manual unresolved source requires review')
        m=raw['manual']
        self.publisher=ManualPublisher(self.path,m['owner'],m['channel'],self.api,rejected_type,
                                       clock=clock,checkpoint=self,stop_requested=checkpoint.stop.is_set)
    def verify(self):
        with self.cp._lock:
            self.cp._guard()
            g,raw,repair=self.local.verify()
            if repair: raise LedgerError('manual checkpoint requires repair')
            return g,raw,repair
    def load(self): return self.verify()[1]
    def _commit(self,kind,raw=None,**kw):
        cp=self.cp
        with cp._lock:
            self.verify()
            if raw is not None: self.local.save(raw)
            cp.pin=cp.coordinator.append(cp.root,dict(kind=kind,epoch=cp.epoch,token=cp.token,**kw))
            self.verify()
    def save(self,candidate):
        try:
            raw=self.verify()[1]
            if canonical(raw)==canonical(candidate): return
            if self._ingest is not None:
                updates,stamp=self._ingest
                if canonical(_ingest_plan(raw,updates,stamp,record_offset=self.cp.ledger.record_offset))!=canonical(candidate):
                    raise LedgerError('manual ingestion mismatch')
                self._commit('manual_ingest',candidate,updates=updates,stamp=stamp)
                return
            m=raw['manual']; keys=self.publisher._next_batch(); ids=[int(k) for k in keys]
            if not ids or self._pending is not None: raise LedgerError('unexpected manual state mutation')
            method='copyMessage' if len(ids)==1 else 'copyMessages'
            payload=dict(chat_id=m['channel'],from_chat_id=m['owner'])
            payload.update(message_id=ids[0]) if len(ids)==1 else payload.update(message_ids=ids)
            ident=dict(kind='manual',source=str(m['owner']),destination=m['channel'],ids=ids)
            if canonical(_intent_plan(raw,ident,payload,method,self.clock()))!=canonical(candidate):
                raise LedgerError('manual intent mismatch')
            self._commit('intent',candidate,stream='manual',method=method,payload=payload,identity=ident)
            self._pending=(operation_id(self.cp.ledger.scope,ident),method,payload,ident)
        except Exception:
            self.cp._fail(); raise
    def ingest(self,updates):
        with self._lock:
            try:
                sanitized=_sanitize(updates); stamp=self.clock()
                self._ingest=(sanitized,stamp)
                # Use one exact timestamp for all album members.
                original=self.publisher.clock
                self.publisher.clock=lambda:stamp
                try: return self.publisher.ingest(sanitized,record_offset=self.cp.ledger.record_offset)
                finally: self.publisher.clock=original
            except Exception:
                self.cp._fail(); raise
            finally: self._ingest=None
    def api(self,method,payload=None,timeout=25):
        cp=self.cp
        try:
            p=_payload(method,payload)
            if method in ('copyMessage','copyMessages'):
                if self._pending is None: raise LedgerError('no admitted manual batch')
                op,m,frozen,ident=self._pending
                if m!=method or frozen!=p: raise LedgerError('manual payload changed')
                self._pending=None
            elif method=='sendMessage':
                with cp.ledger._tx() as cur:
                    state,_=cp.ledger._replay(cur,cp.pin.ledger)
                    journal=cp.ledger._journal(cur,state)
                ident=resolve('manual',method,p,{NAMES[0]:cp.verify()[1],NAMES[2]:self.verify()[1]},journal)
                op=operation_id(cp.ledger.scope,ident)
                self._commit('intent',stream='manual',method=method,payload=p,identity=ident)
            else: raise LedgerError('unsupported manual method')
            self._commit('expose',op=op)
            self.verify()
            response=json.loads(canonical(self.transport(method,copy.deepcopy(p))))
            receipts=_receipts(method,p,response)
            raw=None
            if ident['kind']=='manual':
                raw=self.verify()[1]
                for mid,receipt in zip(ident['ids'],receipts):
                    raw['manual']['records'][str(mid)].update(status='acknowledged',destination_id=receipt)
            self._commit('ack',raw,op=op,receipts=receipts,response=response)
            return response
        except Exception:
            cp._fail(); raise
    def run_one(self):
        with self._lock:
            try:
                self.verify()
                result=self.publisher.run_one()
                self.verify() # publisher catches optional confirmation errors
                return result
            except Exception:
                self.cp._fail(); raise
