"""F.7c.1b.3c.2a: synthetic durable copy lifecycle, no real Telegram I/O.
Uses original publisher batch selection. Optional confirmation is separate.
"""
import copy
import hashlib
import hmac
from manual_admission_ledger import ManualAdmissionLedger,_MemoryCheckpoint,_forbid_transport,_NoRejection
from manual_publisher import ManualPublisher,MAX_ATTEMPTS
from attempt_postgres_ledger import evidence_body
from delta_ledger import LedgerError,canonical,sha,integer

def copy_id(scope,ids,generation):
    return sha(canonical(['manual-copy-v1',scope,ids,generation]))

class ManualCopyLedger(ManualAdmissionLedger):
    def __init__(self,connect,scope,key,public_key,reviewer_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,public_key,reviewer_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3c.2a manual copy',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['manual-copy-v1-genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['manual-copy-v1-event',self.scope,rev,previous])

    def _batch(self,state,now):
        m=state['manual_state']['manual']
        if state.get('manual_active') is not None or now<state.get('bot_retry_at_ms',0):
            return []
        cp=_MemoryCheckpoint(state['manual_state'])
        p=ManualPublisher('unused-fixture-path',m['owner'],m['channel'],
            _forbid_transport,_NoRejection,clock=lambda:now/1000,checkpoint=cp)
        return [int(k) for k in p._next_batch()]

    def _alert_targets(self,state,chat):
        ids=set()
        for row in state.get('history',{}).values():
            r=row['receipts'].get(chat)
            if r: ids.add(r['message_id'])
        for row in state.get('held',{}).values():
            if row['attempt']:
                for d in row['attempt']['destinations']:
                    if d['chat']==chat and d['attempt']['phase']=='acknowledged':
                        ids.add(d['attempt']['message_id'])
        a=state.get('attempt_state')
        if a:
            for d in a.destinations:
                if d.chat==chat and d.attempt.phase=='acknowledged':
                    ids.add(d.attempt.message_id)
        return ids

    def _manual_targets(self,state):
        return {mid for row in state.get('manual_copies',{}).values()
                for mid in row.get('receipts',[])}

    def _apply_event(self,state,event,previous):
        if event.get('kind')!='checkpoint':
            return super()._apply_event(state,event,previous)
        action=event.get('action')
        if action=='manual_ingest' and state.get('manual_active') is not None:
            raise LedgerError('manual ingestion deferred during active copy')
        if action=='attempt' and event.get('event_kind')=='ack':
            if (event.get('destination')==state['chats']['channel']
                    and event.get('message_id') in self._manual_targets(state)):
                raise LedgerError('manual receipt target already used')
        if action=='review_quarantine':
            r=event.get('receipts')
            if isinstance(r,dict):
                v=r.get(state['chats']['channel'])
                if isinstance(v,dict) and v.get('message_id') in self._manual_targets(state):
                    raise LedgerError('manual receipt target already used')
        if action!='manual_copy':
            result=super()._apply_event(state,event,previous)
            if action=='bind_fifo':
                state.update(manual_active=None,manual_copies={})
            return result
        try:
            self._guard_event(state,event)
            common={'kind','action','epoch','token','at','phase','op'}
            phase=event['phase']; op=event['op']
            m=state['manual_state']['manual']; records=m['records']
            rows=state['manual_copies']; row=rows.get(op)
            if phase=='intent':
                if set(event)!=common|{'ids','generation'} or row is not None:
                    raise LedgerError('exact unique copy intent required')
                ids=event['ids']; gen=event['generation']
                if (not isinstance(ids,list) or not 1<=len(ids)<=100
                        or any(not integer(i,1,2**63-1) for i in ids)
                        or ids!=sorted(set(ids)) or ids!=self._batch(state,event['at'])
                        or not integer(gen,1,MAX_ATTEMPTS)
                        or any(records[str(i)]['attempts']+1!=gen for i in ids)
                        or op!=copy_id(self.scope,ids,gen)):
                    raise LedgerError('exact ready authorized batch required')
                rows[op]=dict(ids=ids[:],generation=gen,phase='intent',receipts=[])
                state['manual_active']=op
                for i in ids:
                    records[str(i)].update(status='in_flight',attempts=gen)
            else:
                if not row or state['manual_active']!=op:
                    raise LedgerError('exact active copy required')
                if phase=='expose':
                    if (set(event)!=common or row['phase']!='intent'
                            or event['at']<state.get('bot_retry_at_ms',0)):
                        raise LedgerError('copy exposure forbidden')
                    row['phase']='exposed'
                elif phase=='cancel':
                    if set(event)!=common or row['phase']!='intent':
                        raise LedgerError('only unexposed intent can cancel')
                    # Retain the operation identity; no automatic reuse.
                    row['phase']='cancelled'
                    for i in row['ids']: records[str(i)]['status']='failed'
                    state['manual_active']=None
                elif phase in ('ack','unknown','rejected','rate_limited'):
                    if set(event)!=common|{'outcome','signature'} or row['phase']!='exposed':
                        raise LedgerError('exact exposed copy outcome required')
                    out=event['outcome']
                    if not isinstance(out,dict) or out.get('kind')!=phase:
                        raise LedgerError('invalid copy outcome')
                    sig=event['signature']
                    if type(sig) is not str or len(sig)!=128: raise LedgerError('invalid outcome signature')
                    self.public_key.verify(bytes.fromhex(sig),evidence_body(self.scope,previous,event))
                    ids=row['ids']; received=[]
                    if phase in ('ack','unknown'):
                        if set(out)!={'kind','receipts'}: raise LedgerError('invalid receipts')
                        received=out['receipts']
                        if (not isinstance(received,list)
                                or any(not integer(i,1,2**63-1) for i in received)
                                or len(set(received))!=len(received)
                                or len(received)>len(ids)
                                or (phase=='ack' and len(received)!=len(ids))
                                or set(received)&(self._manual_targets(state)|self._alert_targets(state,m['channel']))):
                            raise LedgerError('invalid or reused receipt target')
                    elif phase=='rate_limited':
                        if set(out)!={'kind','retry_after'} or not integer(out['retry_after'],1,86400):
                            raise LedgerError('invalid confirmed 429')
                    elif set(out)!={'kind'}: raise LedgerError('invalid rejection')
                    for pos,i in enumerate(ids):
                        r=records[str(i)]
                        if phase=='ack': r.update(status='acknowledged',destination_id=received[pos])
                        elif phase=='unknown':
                            r['status']='uncertain'
                            if received: r['partial_receipts']=received[:]
                        elif phase=='rate_limited' and row['generation']<MAX_ATTEMPTS:
                            r.update(status='pending',ready_at=(event['at']+1000*out['retry_after'])/1000)
                        else: r['status']='failed'
                    if phase=='rate_limited':
                        until=event['at']+1000*out['retry_after']
                        state['bot_retry_at_ms']=max(state.get('bot_retry_at_ms',0),until)
                        m['cooldown_until']=max(m['cooldown_until'],until/1000)
                    row.update(phase=phase,receipts=received[:],outcome=copy.deepcopy(out),signature=sig)
                    state['manual_active']=None
                else: raise LedgerError('invalid copy phase')
            state['clock']=event['at']
            return state
        except LedgerError:
            raise
        except Exception as exc:
            raise LedgerError('invalid manual copy event') from exc

    def next_copy(self,expected,token):
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            now=self._now(cur)
            self._guard_event(state,dict(at=now,epoch=state['epoch'],token=token))
            ids=self._batch(state,now)
            if not ids: return None
            m=state['manual_state']['manual']
            gen=m['records'][str(ids[0])]['attempts']+1
            op=copy_id(self.scope,ids,gen)
            payload=dict(chat_id=m['channel'],from_chat_id=m['owner'])
            payload.update(message_id=ids[0]) if len(ids)==1 else payload.update(message_ids=ids)
            return dict(kind='checkpoint',action='manual_copy',epoch=state['epoch'],token=token,
                        phase='intent',op=op,ids=ids,generation=gen),('copyMessage' if len(ids)==1 else 'copyMessages'),payload

    def copy_view(self,expected):
        with self._tx() as cur:
            s,_=self._replay(cur,expected)
            return copy.deepcopy(dict(active=s.get('manual_active'),copies=s.get('manual_copies',{}),
                                      authorized_to_send=False))
