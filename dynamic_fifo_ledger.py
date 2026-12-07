"""F.7c.1b.3b.2b.5 dynamic admission in an isolated authenticated FIFO.
Fresh scope only. Explicit exact pins, stable submission IDs, bounded log.
No migration, external witness, automatic takeover or live transport.
"""
import copy
import hashlib
import hmac
from zone_fifo_ledger import ZoneFifoLedger
from delta_ledger import LedgerError,canonical,sha,integer,hex64
from signal_outbox import validate_outbox,validate_snapshot,empty,MAX_ITEMS,MAX_ID
from delivery_state import SESSION_ID


class DynamicFifoLedger(ZoneFifoLedger):
    def __init__(self,connect,scope,key,public_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,public_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3b.2b.5 dynamic FIFO',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['dynamic-fifo-v1-genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['dynamic-fifo-v1-event',self.scope,rev,previous])

    def _apply_event(self,state,event,previous):
        if event.get('kind')!='checkpoint':
            return super()._apply_event(state,event,previous)
        common={'kind','action','epoch','token','at'}
        action=event.get('action')
        try:
            if action=='bind_fifo':
                if (set(event)!=common|{'queue','owner_chat','vip_chat'}
                        or 'fifo' in state or event['queue']!=empty()):
                    raise LedgerError('fresh empty FIFO required')
                self._guard_event(state,event)
                q=copy.deepcopy(event['queue']); validate_outbox(q)
                owner=event['owner_chat']; vip=event['vip_chat']
                if (type(owner) is not str or not owner.isascii() or not owner.isdecimal()
                        or not 1<=len(owner)<=19 or owner.startswith('0')
                        or type(vip) is not str or not vip.startswith('-100')
                        or not vip[1:].isascii() or not vip[1:].isdecimal()
                        or not 5<=len(vip)<=20):
                    raise LedgerError('exact fixture chat configuration required')
                state.update(fifo=q,chats={'owner':owner,'channel':vip},history={},
                             observations={},zones={},submissions={},
                             bound_head=None,settled=None,clock=event['at'])
                return state
            if action=='enqueue_fifo':
                if set(event)!=common|{'submission_id','entry_id','session','snapshot'}:
                    raise LedgerError('exact admission fields required')
                self._guard_event(state,event)
                q=state.get('fifo'); validate_outbox(q)
                sid=event['submission_id']; session=event['session']; snapshot=event['snapshot']
                validate_snapshot(snapshot)
                if (not hex64(sid) or sid in state['submissions']
                        or type(session) is not str or not 1<=len(session)<=128
                        or not integer(event['entry_id'],1,MAX_ID-1)
                        or event['entry_id']!=q['next_id']):
                    raise LedgerError('invalid or duplicate admission identity')
                if len(q['items'])>=MAX_ITEMS or q['next_id']>=MAX_ID:
                    raise LedgerError('FIFO capacity exhausted; not accepted')
                e=dict(id=q['next_id'],session=session,snapshot=copy.deepcopy(snapshot))
                q['items'].append(e)
                q['next_id']+=1
                validate_outbox(q)
                state['submissions'][sid]=dict(entry_id=e['id'],payload_sha=sha(canonical([session,snapshot])))
                state['clock']=event['at']
                return state
            if action=='advance_fifo' and state.get('settled') is None and state.get('bound_head') is None:
                # Initial activation of an empty-start dynamic FIFO.
                if set(event)!=common|{'entry_id','head_sha'} or 'attempt_state' in state:
                    raise LedgerError('exact initial activation required')
                self._guard_event(state,event)
                q=state.get('fifo'); validate_outbox(q)
                if (not q['items'] or not integer(event['entry_id'],1,MAX_ID-1)
                        or event['entry_id']!=q['items'][0]['id']
                        or event['head_sha']!=sha(canonical(q['items'][0]))):
                    raise LedgerError('exact head required')
                return self._activate(state,event,previous)
            return super()._apply_event(state,event,previous)
        except LedgerError:
            raise
        except (ValueError,TypeError,KeyError,IndexError,OverflowError) as exc:
            raise LedgerError('invalid dynamic FIFO event') from exc

    def admit(self,expected,token,submission_id,snapshot,*,reviewed=False,_fault=None):
        """Return (new exact pin, assigned entry ID). No automatic pin refresh.
        Same submission and payload at a verified current pin returns its
        existing ID, including after settlement. A different payload is denied.
        """
        if reviewed is not True or not hex64(submission_id):
            raise LedgerError('explicit admission and stable submission ID required')
        try:
            snapshot=copy.deepcopy(snapshot)
            validate_snapshot(snapshot)
            digest=sha(canonical([SESSION_ID,snapshot]))
        except (ValueError,TypeError,OverflowError) as exc:
            raise LedgerError('invalid observation') from exc
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            self._guard_event(state,dict(at=self._now(cur),epoch=state['epoch'],token=token))
            q=state.get('fifo'); validate_outbox(q)
            prior=state['submissions'].get(submission_id)
            if prior is not None:
                if prior['payload_sha']!=digest:
                    raise LedgerError('submission ID payload mismatch')
                return expected,prior['entry_id']
            entry_id=q['next_id']
            cmd=dict(kind='checkpoint',action='enqueue_fifo',epoch=state['epoch'],token=token,
                     submission_id=submission_id,entry_id=entry_id,session=SESSION_ID,snapshot=snapshot)
        return self.append(expected,cmd,_fault=_fault),entry_id

    def fifo_view(self,expected):
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            return copy.deepcopy(dict(queue=state.get('fifo'),bound_head=state.get('bound_head'),
                                      settled=state.get('settled'),history=state.get('history',{}),
                                      zones=state.get('zones',{}),observations=state.get('observations',{}),
                                      submissions=state.get('submissions',{}),authorized_to_send=False))
