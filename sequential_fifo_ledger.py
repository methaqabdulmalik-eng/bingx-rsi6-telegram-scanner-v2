"""Bounded sequential distinct-key FIFO fixture. No live operation or migration."""
import copy
import hashlib
import hmac
from fifo_attempt_ledger import FifoAttemptLedger
from cooldown_attempt_ledger import CooldownAttemptLedger
from alert_dispatch_fixture import _head
from operation_identity import episode,alert_text
from delta_ledger import LedgerError,canonical,sha,integer
from signal_outbox import KEY,validate_outbox


class SequentialFifoLedger(FifoAttemptLedger):
    def __init__(self,connect,scope,key,public_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,public_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3b.2b.3 sequential FIFO',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['sequential-fifo-v1-genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['sequential-fifo-v1-event',self.scope,rev,previous])

    def _apply_event(self,state,event,previous):
        if event.get('kind')!='checkpoint':
            return super()._apply_event(state,event,previous)
        action=event.get('action')
        history=state.get('history',{})
        if action=='bind_fifo':
            result=super()._apply_event(state,event,previous)
            state['chats']={'owner':event['owner_chat'],'channel':event['vip_chat']}
            state['history']={}
            return result
        if action=='attempt' and event.get('event_kind')=='ack':
            for row in history.values():
                prior=row['receipts'].get(event.get('destination'))
                if prior and prior['message_id']==event.get('message_id'):
                    raise LedgerError('historical receipt target already used')
        if action=='settle_fifo':
            result=super()._apply_event(state,event,previous)
            settled=state['settled']
            ident=str(settled['entry_id'])
            if ident in history or any(x['episode']==settled['episode'] for x in history.values()):
                raise LedgerError('duplicate historical settlement')
            state['history'][ident]=copy.deepcopy(settled)
            return result
        if action!='advance_fifo':
            return super()._apply_event(state,event,previous)
        common={'kind','action','epoch','token','at'}
        if set(event)!=common|{'entry_id','head_sha'} or state.get('settled') is None:
            raise LedgerError('exact prior settlement required')
        q=state['fifo']; validate_outbox(q)
        if not q['items']:
            raise LedgerError('FIFO empty')
        zones={r['key']:r['direction'] for r in history.values()}
        entry,key,record,dests=_head({KEY:q,'zones':zones},{'manual':state['chats']})
        if (not integer(event['entry_id'],1,2**63-2) or entry['id']!=event['entry_id']
                or sha(canonical(entry))!=event['head_sha']
                or any(r['episode']==episode(record) for r in history.values())):
            raise LedgerError('exact new distinct FIFO head required')
        payloads={d:sha(canonical(dict(chat_id=d,text=alert_text(record),parse_mode='HTML'))) for d in dests}
        start={k:event[k] for k in common}
        start.update(action='start',episode=episode(record),payloads=payloads)
        # Previous signed events and settlements remain in the authenticated log.
        # Replace only active attempt state after a completed predecessor.
        state.pop('attempt_state')
        CooldownAttemptLedger._apply_event(self,state,start,previous)
        state['settled']=None
        state['bound_head']=dict(entry_id=entry['id'],key=key,record=record,head_sha=event['head_sha'])
        return state

    def advance(self,expected,token,*,reviewed=False,_fault=None):
        if reviewed is not True:
            raise LedgerError('explicit synthetic advance review required')
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            q=state.get('fifo')
            if not q or not q['items']:
                raise LedgerError('FIFO empty')
            e=q['items'][0]
            cmd=dict(kind='checkpoint',action='advance_fifo',epoch=state['epoch'],token=token,
                     entry_id=e['id'],head_sha=sha(canonical(e)))
        return self.append(expected,cmd,_fault=_fault)

    def fifo_view(self,expected):
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            return copy.deepcopy(dict(queue=state.get('fifo'),bound_head=state.get('bound_head'),
                                      settled=state.get('settled'),history=state.get('history',{}),
                                      authorized_to_send=False))
