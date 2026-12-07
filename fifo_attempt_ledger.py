"""One-head synthetic FIFO binding and atomic completion in attempt event log.
Uses the real outbox schema and head formatter. Not a migration of the
existing checkpoint or a multi-episode runner. Tail and all events retained.
"""
import copy
import hashlib
import hmac
from cooldown_attempt_ledger import CooldownAttemptLedger
from alert_dispatch_fixture import _head
from operation_identity import episode,alert_text
from attempt_replay import ready_for_settlement
from delta_ledger import LedgerError,canonical,sha,integer,hex64,MAX_TTL_MS
from signal_outbox import KEY,validate_outbox


class FifoAttemptLedger(CooldownAttemptLedger):
    def __init__(self,connect,scope,key,public_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,public_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3b.2b.2 one-head FIFO',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['fifo-attempt-v1-genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['fifo-attempt-v1-event',self.scope,rev,previous])

    def _apply_event(self,state,event,previous):
        if event.get('kind')!='checkpoint':
            return super()._apply_event(state,event,previous)
        action=event.get('action')
        if action=='start':
            raise LedgerError('unbound start forbidden')
        if action=='attempt':
            if 'fifo' not in state or state.get('settled') is not None:
                raise LedgerError('active bound FIFO head required')
            return super()._apply_event(state,event,previous)
        common={'kind','action','epoch','token','at'}
        try:
            if action=='bind_fifo':
                if set(event)!=common|{'queue','owner_chat','vip_chat'} or 'fifo' in state:
                    raise LedgerError('one immutable queue binding required')
                q=copy.deepcopy(event['queue'])
                validate_outbox(q)
                owner=event['owner_chat']; vip=event['vip_chat']
                if (type(owner) is not str or not owner.isascii() or not owner.isdecimal()
                        or not 1<=len(owner)<=19 or owner.startswith('0')
                        or type(vip) is not str or not vip.startswith('-100')
                        or not vip[1:].isascii() or not vip[1:].isdecimal()
                        or not 5<=len(vip)<=20):
                    raise LedgerError('exact fixture chat configuration required')
                entry,key,record,dests=_head({KEY:q,'zones':{}},{'manual':{'owner':owner,'channel':vip}})
                # Replay uses the persisted entry session, never current process ID.
                payloads={d:sha(canonical(dict(chat_id=d,text=alert_text(record),parse_mode='HTML'))) for d in dests}
                start={k:event[k] for k in common}
                start.update(action='start',episode=episode(record),payloads=payloads)
                super()._apply_event(state,start,previous)
                state['fifo']=q
                state['bound_head']=dict(entry_id=entry['id'],key=key,record=record,
                                         head_sha=sha(canonical(entry)))
                return state
            if action=='settle_fifo':
                if set(event)!=common|{'entry_id','head_sha'} or state.get('settled') is not None:
                    raise LedgerError('exact unique settlement required')
                at=event['at']
                if (not integer(at,state['clock'],2**63-1-MAX_TTL_MS)
                        or state['owner'] is None or at>=state['expiry']
                        or not integer(event['epoch'],1,16384) or event['epoch']!=state['epoch']
                        or not hex64(event['token']) or not hmac.compare_digest(event['token'],state['owner'])):
                    raise LedgerError('active owner required')
                bound=state.get('bound_head'); s=state.get('attempt_state')
                q=state.get('fifo'); validate_outbox(q)
                if (bound is None or s is None or not q['items']
                        or not integer(event['entry_id'],1,2**63-2)
                        or event['entry_id']!=bound['entry_id'] or q['items'][0]['id']!=bound['entry_id']
                        or event['head_sha']!=bound['head_sha'] or sha(canonical(q['items'][0]))!=bound['head_sha']
                        or s.episode!=episode(bound['record']) or not ready_for_settlement(s)):
                    raise LedgerError('exact FIFO head and both durable ACKs required')
                state['settled']=dict(entry_id=bound['entry_id'],head_sha=bound['head_sha'],
                                      episode=s.episode,key=bound['key'],direction=bound['record']['direction'],
                                      receipts={d.chat:dict(operation=d.operation,message_id=d.attempt.message_id)
                                                for d in s.destinations},
                                      prior_revision=previous.revision,prior_digest=previous.digest)
                q['items'].pop(0)
                state['clock']=at
                return state
            raise LedgerError('unsupported FIFO action')
        except LedgerError:
            raise
        except (ValueError,TypeError,KeyError,IndexError,OverflowError) as exc:
            raise LedgerError('invalid FIFO event') from exc

    def fifo_view(self,expected):
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            return copy.deepcopy(dict(queue=state.get('fifo'),bound_head=state.get('bound_head'),
                                      settled=state.get('settled'),authorized_to_send=False))

    def settle(self,expected,token,*,reviewed=False,_fault=None):
        if reviewed is not True:
            raise LedgerError('explicit synthetic settlement review required')
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            h=state.get('bound_head')
            if h is None: raise LedgerError('missing head')
            cmd=dict(kind='checkpoint',action='settle_fifo',epoch=state['epoch'],token=token,
                     entry_id=h['entry_id'],head_sha=h['head_sha'])
        return self.append(expected,cmd,_fault=_fault)
