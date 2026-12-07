"""Fresh synthetic FIFO scope with completed-zone dedup and neutral rearm.

A partial/uncertain head still blocks advancement. No retirement of
unresolved effects, no live transport, no dynamic admission or migration.
"""
import copy
import hashlib
import hmac
from sequential_fifo_ledger import SequentialFifoLedger
from cooldown_attempt_ledger import CooldownAttemptLedger
from alert_dispatch_fixture import _head
from operation_identity import episode,alert_text
from delta_ledger import LedgerError,canonical,sha,integer,hex64,MAX_TTL_MS
from signal_outbox import KEY,validate_outbox


class ZoneFifoLedger(SequentialFifoLedger):
    def __init__(self,connect,scope,key,public_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,public_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3b.2b.4 completed zones',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['zone-fifo-v1-genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['zone-fifo-v1-event',self.scope,rev,previous])

    def _guard_event(self,state,event):
        at=event['at']
        if (not integer(at,state['clock'],2**63-1-MAX_TTL_MS)
                or state['owner'] is None or at>=state['expiry']
                or not integer(event['epoch'],1,16384) or event['epoch']!=state['epoch']
                or not hex64(event['token']) or not hmac.compare_digest(event['token'],state['owner'])):
            raise LedgerError('active exact owner required')

    def _activate(self,state,event,previous):
        q=state['fifo']; validate_outbox(q)
        if not q['items']:
            raise LedgerError('FIFO empty')
        e=q['items'][0]; obs=e['snapshot']; key=obs['symbol']+'|'+obs['timeframe']
        direction='long' if obs['rsi']<=5 else 'short' if obs['rsi']>=98 else None
        prior=state['zones'].get(key)
        state.pop('attempt_state',None)
        state['bound_head']=None
        state['settled']=None
        if direction is None or prior==direction:
            status=('rearmed' if prior is not None else 'neutral') if direction is None else 'duplicate_suppressed'
            if direction is None: state['zones'].pop(key,None)
            row=dict(entry_id=e['id'],head_sha=sha(canonical(e)),key=key,
                     status=status,prior_zone=prior,direction=direction,
                     prior_revision=previous.revision,prior_digest=previous.digest)
            ident=str(e['id'])
            if ident in state['history'] or ident in state['observations']:
                raise LedgerError('duplicate terminal observation')
            state['observations'][ident]=row
            state['settled']=copy.deepcopy(row)
            q['items'].pop(0)
            state['clock']=event['at']
            return state
        # The exact real FIFO-derived record is used; completed zone is
        # consulted above, not passed to the distinct-key helper.
        entry,key,record,dests=_head({KEY:q,'zones':{}},{'manual':state['chats']})
        ep=episode(record)
        if any(r['episode']==ep for r in state['history'].values()):
            raise LedgerError('previous exact episode requires review')
        payloads={d:sha(canonical(dict(chat_id=d,text=alert_text(record),parse_mode='HTML'))) for d in dests}
        start={k:event[k] for k in ('kind','action','epoch','token','at')}
        start.update(action='start',episode=ep,payloads=payloads)
        CooldownAttemptLedger._apply_event(self,state,start,previous)
        state['bound_head']=dict(entry_id=entry['id'],key=key,record=record,head_sha=sha(canonical(entry)))
        return state

    def _apply_event(self,state,event,previous):
        if event.get('kind')!='checkpoint':
            return super()._apply_event(state,event,previous)
        action=event.get('action')
        common={'kind','action','epoch','token','at'}
        try:
            if action=='bind_fifo':
                if set(event)!=common|{'queue','owner_chat','vip_chat'} or 'fifo' in state:
                    raise LedgerError('one immutable queue binding required')
                self._guard_event(state,event)
                owner=event['owner_chat']; vip=event['vip_chat']
                if (type(owner) is not str or not owner.isascii() or not owner.isdecimal()
                        or not 1<=len(owner)<=19 or owner.startswith('0')
                        or type(vip) is not str or not vip.startswith('-100')
                        or not vip[1:].isascii() or not vip[1:].isdecimal()
                        or not 5<=len(vip)<=20):
                    raise LedgerError('exact fixture chat configuration required')
                q=copy.deepcopy(event['queue']); validate_outbox(q)
                state.update(fifo=q,chats={'owner':owner,'channel':vip},
                             history={},observations={},zones={})
                return self._activate(state,event,previous)
            if action=='advance_fifo':
                if set(event)!=common|{'entry_id','head_sha'} or state.get('settled') is None:
                    raise LedgerError('exact prior terminal head required')
                self._guard_event(state,event)
                q=state['fifo']; validate_outbox(q)
                if (not q['items'] or not integer(event['entry_id'],1,2**63-2)
                        or q['items'][0]['id']!=event['entry_id']
                        or sha(canonical(q['items'][0]))!=event['head_sha']):
                    raise LedgerError('exact next head required')
                return self._activate(state,event,previous)
            if action=='settle_fifo':
                result=super()._apply_event(state,event,previous)
                row=state['settled']
                state['zones'][row['key']]=row['direction']
                return result
            return super()._apply_event(state,event,previous)
        except LedgerError:
            raise
        except (ValueError,TypeError,KeyError,IndexError,OverflowError) as exc:
            raise LedgerError('invalid zone FIFO event') from exc

    def fifo_view(self,expected):
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            return copy.deepcopy(dict(queue=state.get('fifo'),bound_head=state.get('bound_head'),
                                      settled=state.get('settled'),history=state.get('history',{}),
                                      zones=state.get('zones',{}),observations=state.get('observations',{}),
                                      authorized_to_send=False))
