"""F.7c.1b.3b.2b.6 reviewed quarantine of blocked FIFO heads.
Synthetic scope only. Unresolved evidence remains authenticated; quarantine
is not delivery, settlement, automatic retry, retirement or permission to send.
"""
from dataclasses import asdict
import copy
import hashlib
import hmac
import json
from dynamic_fifo_ledger import DynamicFifoLedger
from delta_ledger import LedgerError,canonical,sha,integer
from signal_outbox import validate_outbox,MAX_ID

MAX_HELD=2048

class QuarantineFifoLedger(DynamicFifoLedger):
    def __init__(self,connect,scope,key,public_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,public_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3b.2b.6 quarantine FIFO',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['quarantine-fifo-v1-genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['quarantine-fifo-v1-event',self.scope,rev,previous])

    def _hold(self,state,event,previous,entry,key,reason,attempt=None):
        q=state['fifo']; ident=str(entry['id'])
        held=state['held']
        if (len(held)>=MAX_HELD or ident in held or ident in state['history']
                or ident in state['observations']):
            raise LedgerError('quarantine capacity exhausted or duplicate head; not moved')
        # Frozen evidence is a JSON document, not a live State dataclass.
        # Normalize tuple destinations to lists at creation; canonical bytes
        # and existing review hashes are unchanged by this representation.
        row=dict(entry=copy.deepcopy(entry),key=key,reason=reason,
                 head_sha=sha(canonical(entry)),prior_revision=previous.revision,
                 prior_digest=previous.digest,at=event['at'],
                 attempt=json.loads(canonical(asdict(attempt))) if attempt is not None else None,
                 record=copy.deepcopy(state['bound_head']['record']) if attempt is not None else None)
        held[ident]=row
        state['blocked'].setdefault(key.casefold(),ident)
        q['items'].pop(0)
        validate_outbox(q)
        state.pop('attempt_state',None)
        state['bound_head']=None
        state['settled']=dict(entry_id=entry['id'],status='held_for_review',head_sha=row['head_sha'])
        state['clock']=event['at']
        return state

    def _activate(self,state,event,previous):
        q=state['fifo']; validate_outbox(q)
        if not q['items']: raise LedgerError('FIFO empty')
        entry=q['items'][0]; obs=entry['snapshot']
        key=obs['symbol']+'|'+obs['timeframe']
        if key.casefold() in state['blocked']:
            return self._hold(state,event,previous,entry,key,'pair_quarantined')
        return super()._activate(state,event,previous)

    def _apply_event(self,state,event,previous):
        if event.get('kind')!='checkpoint':
            return super()._apply_event(state,event,previous)
        action=event.get('action')
        if action=='bind_fifo':
            result=super()._apply_event(state,event,previous)
            result.update(held={},blocked={})
            return result
        if action=='attempt' and event.get('event_kind')=='ack':
            for row in state.get('held',{}).values():
                attempt=row['attempt']
                if attempt:
                    for d in attempt['destinations']:
                        if (d['chat']==event.get('destination') and
                                d['attempt']['phase']=='acknowledged' and
                                d['attempt']['message_id']==event.get('message_id')):
                            raise LedgerError('quarantined receipt target already used')
        if action!='quarantine_head':
            return super()._apply_event(state,event,previous)
        try:
            if set(event)!={'kind','action','epoch','token','at','entry_id','head_sha'}:
                raise LedgerError('exact quarantine fields required')
            self._guard_event(state,event)
            q=state['fifo']; validate_outbox(q)
            h=state.get('bound_head'); a=state.get('attempt_state')
            if (not q['items'] or not h or not a or state.get('settled') is not None
                    or not integer(event['entry_id'],1,MAX_ID-1)
                    or event['entry_id']!=h['entry_id'] or event['entry_id']!=q['items'][0]['id']
                    or event['head_sha']!=h['head_sha']
                    or event['head_sha']!=sha(canonical(q['items'][0]))):
                raise LedgerError('exact active FIFO head required')
            phases=[d.attempt.phase for d in a.destinations]
            # Never abandon an actionable destination or a temporary 429 wait.
            if (not all(p in ('acknowledged','uncertain','exposed','exhausted') for p in phases)
                    or not any(p in ('uncertain','exposed','exhausted') for p in phases)):
                raise LedgerError('unresolved terminal-blocked head required')
            return self._hold(state,event,previous,q['items'][0],h['key'],'unresolved_delivery',a)
        except LedgerError:
            raise
        except (ValueError,TypeError,KeyError,IndexError,OverflowError) as exc:
            raise LedgerError('invalid quarantine event') from exc

    def quarantine(self,expected,token,*,reviewed=False,_fault=None):
        if reviewed is not True:
            raise LedgerError('explicit synthetic quarantine review required')
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            h=state.get('bound_head')
            if not h: raise LedgerError('no active head')
            cmd=dict(kind='checkpoint',action='quarantine_head',epoch=state['epoch'],token=token,
                     entry_id=h['entry_id'],head_sha=h['head_sha'])
        return self.append(expected,cmd,_fault=_fault)

    def fifo_view(self,expected):
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            return copy.deepcopy(dict(queue=state.get('fifo'),bound_head=state.get('bound_head'),
                                      settled=state.get('settled'),history=state.get('history',{}),
                                      zones=state.get('zones',{}),observations=state.get('observations',{}),
                                      submissions=state.get('submissions',{}),held=state.get('held',{}),
                                      blocked=state.get('blocked',{}),authorized_to_send=False))
