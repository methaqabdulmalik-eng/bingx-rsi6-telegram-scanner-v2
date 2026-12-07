"""Synthetic optional timing edits, separate from initial send receipts.
One edit per acknowledged parent, no automatic retry or real network.
"""
import copy
import hashlib
import hmac
import re
from datetime import datetime
from reviewed_quarantine_ledger import ReviewedQuarantineLedger
from attempt_postgres_ledger import evidence_body
from operation_identity import alert_text
from delta_ledger import LedgerError,canonical,sha,integer

def edit_id(scope,parent):
    return sha(canonical(['F.7c.1b.3b.3-edit',scope,parent]))

def validate_edit(record,payload,chat,mid):
    if (type(payload) is not dict or set(payload)!={'chat_id','message_id','text','parse_mode'}
            or payload['chat_id']!=chat or type(payload['message_id']) is not int
            or payload['message_id']!=mid or payload['parse_mode']!='HTML'
            or type(payload['text']) is not str):
        raise LedgerError('exact edit target required')
    old=alert_text(record).split('\n'); new=payload['text'].split('\n')
    if len(old)!=len(new): raise LedgerError('edit text shape mismatch')
    for a,b in zip(old,new):
        if a=='Send Time: Pending':
            if not re.fullmatch(r'Send Time: [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}',b):
                raise LedgerError('invalid send timestamp')
            datetime.strptime(b[11:],'%H:%M:%S.%f')
        elif a=='Total Delay: Pending':
            if not re.fullmatch(r'Total Delay: (N/A|[0-9]{1,18} ms)',b):
                raise LedgerError('invalid delay')
        elif a!=b: raise LedgerError('non-timing text changed')

class TimingEditLedger(ReviewedQuarantineLedger):
    def __init__(self,connect,scope,key,public_key,reviewer_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,public_key,reviewer_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3b.3 timing edits',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['timing-edit-v1-genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['timing-edit-v1-event',self.scope,rev,previous])

    def _apply_event(self,state,event,previous):
        if event.get('kind')!='checkpoint' or event.get('action')!='timing_edit':
            result=super()._apply_event(state,event,previous)
            if event.get('action')=='bind_fifo': state['edits']={}
            return result
        try:
            self._guard_event(state,event)
            common={'kind','action','epoch','token','at','phase','parent','edit','chat'}
            phase=event['phase']; chat=event['chat']; parent=event['parent']; eid=event['edit']
            s=state.get('attempt_state'); h=state.get('bound_head')
            if not s or not h or state.get('settled') is not None:
                raise LedgerError('active bound parent required')
            d=next((d for d in s.destinations if d.chat==chat),None)
            if not d or d.attempt.phase!='acknowledged' or d.operation!=parent or eid!=edit_id(self.scope,parent):
                raise LedgerError('exact acknowledged parent required')
            rows=state['edits']; row=rows.get(eid)
            if phase=='intent':
                if set(event)!=common|{'payload'} or row is not None:
                    raise LedgerError('one immutable edit intent per parent')
                validate_edit(h['record'],event['payload'],chat,d.attempt.message_id)
                rows[eid]=dict(parent=parent,chat=chat,entry_id=h['entry_id'],
                    message_id=d.attempt.message_id,payload=copy.deepcopy(event['payload']),phase='intent')
            elif phase in ('expose','deferred'):
                if set(event)!=common or not row or row['phase']!='intent':
                    raise LedgerError('edit intent required')
                if phase=='expose' and event['at']<state.get('bot_retry_at_ms',0):
                    raise LedgerError('shared cooldown active')
                row['phase']='exposed' if phase=='expose' else 'deferred'
            elif phase in ('ack','unknown','confirmed_rejection'):
                extra={'signature','outcome'}
                if set(event)!=common|extra or not row or row['phase']!='exposed':
                    raise LedgerError('exact exposed edit required')
                out=event['outcome']
                if not isinstance(out,dict) or out.get('kind')!=phase:
                    raise LedgerError('invalid outcome')
                if phase=='ack':
                    if set(out)!={'kind','message_id'} or not integer(out['message_id'],1,2**63-1) or out['message_id']!=row['message_id']:
                        raise LedgerError('edit receipt mismatch')
                elif phase=='unknown':
                    if set(out)!={'kind'}: raise LedgerError('invalid unknown outcome')
                elif (set(out)!={'kind','retry_after'} or not integer(out['retry_after'],1,86400)):
                    raise LedgerError('invalid fixture 429')
                sig=event['signature']
                if type(sig) is not str or len(sig)!=128: raise LedgerError('invalid signature')
                self.public_key.verify(bytes.fromhex(sig),evidence_body(self.scope,previous,event))
                row.update(phase=phase,outcome=copy.deepcopy(out),signature=sig)
                if phase=='confirmed_rejection':
                    state['bot_retry_at_ms']=max(state.get('bot_retry_at_ms',0),event['at']+1000*out['retry_after'])
            else: raise LedgerError('invalid edit phase')
            state['clock']=event['at']
            return state
        except LedgerError:
            raise
        except Exception as exc:
            raise LedgerError('invalid timing edit event') from exc

    def edit_view(self,expected):
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            return copy.deepcopy(state.get('edits',{}))
