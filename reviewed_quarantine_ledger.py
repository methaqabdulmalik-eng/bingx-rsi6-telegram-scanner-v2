"""Reviewed synthetic reconciliation of quarantined delivery evidence.

Independent fixture reviewer, exact prior pin and retained row binding.
No automatic retry, no live Telegram proof, no deletion or migration.
Only all-delivered roots with reviewed unsent followups can be released.
"""
import copy
import hashlib
import hmac
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from quarantine_fifo_ledger import QuarantineFifoLedger
from delta_ledger import LedgerError,canonical,sha,integer,hex64
from signal_outbox import MAX_ID,validate_snapshot

def review_body(scope,previous,command):
    return canonical(['F.7c.1b.3b.2b.7-reviewed-fixture',scope,
                      previous.revision,previous.digest,
                      {k:v for k,v in command.items() if k not in ('signature','at')}])

class ReviewedQuarantineLedger(QuarantineFifoLedger):
    def __init__(self,connect,scope,key,public_key,reviewer_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,public_key,synthetic_only=synthetic_only)
        if not isinstance(reviewer_key,Ed25519PublicKey):
            raise LedgerError('independent reviewer required')
        raw=reviewer_key.public_bytes(Encoding.Raw,PublicFormat.Raw)
        if raw==public_key.public_bytes(Encoding.Raw,PublicFormat.Raw):
            raise LedgerError('independent reviewer required')
        self.reviewer_key=reviewer_key
        self.key=hmac.new(self.key,b'F.7c.1b.3b.2b.7 reviewed quarantine'+raw,hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['reviewed-quarantine-v1-genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['reviewed-quarantine-v1-event',self.scope,rev,previous])

    def _apply_event(self,state,event,previous):
        if event.get('kind')!='checkpoint':
            return super()._apply_event(state,event,previous)
        action=event.get('action')
        if action=='bind_fifo':
            result=super()._apply_event(state,event,previous)
            state['reviews']={}
            return result
        if action=='enqueue_fifo':
            # Avoid a case alias bypassing completed-zone dedup after release.
            snap=event.get('snapshot')
            if not isinstance(snap,dict) or not isinstance(snap.get('symbol'),str) or snap['symbol']!=snap['symbol'].upper():
                raise LedgerError('canonical uppercase contract required')
        if action!='review_quarantine':
            return super()._apply_event(state,event,previous)
        try:
            common={'kind','action','epoch','token','at'}
            if set(event)!=common|{'root_id','rows_sha','receipts','signature'}:
                raise LedgerError('exact review fields required')
            self._guard_event(state,event)
            if not integer(event['root_id'],1,MAX_ID-1):
                raise LedgerError('invalid root ID')
            ident=str(event['root_id'])
            root=state['held'].get(ident)
            if not root or root['reason']!='unresolved_delivery' or ident in state['reviews']:
                raise LedgerError('unreviewed unresolved root required')
            pair=root['key'].casefold()
            if state['blocked'].get(pair)!=ident:
                raise LedgerError('exact active quarantine root required')
            rows={i:r for i,r in state['held'].items()
                  if r['key'].casefold()==pair and int(i)>=int(ident)}
            if event['rows_sha']!=sha(canonical(rows)):
                raise LedgerError('exact retained rows required')
            if any((e['snapshot']['symbol']+'|'+e['snapshot']['timeframe']).casefold()==pair
                   for e in state['fifo']['items']):
                raise LedgerError('queued same-pair observations require review first')
            sig=event['signature']
            if type(sig) is not str or len(sig)!=128:
                raise LedgerError('invalid reviewer signature')
            try:
                self.reviewer_key.verify(bytes.fromhex(sig),review_body(self.scope,previous,event))
            except Exception as exc:
                raise LedgerError('independent review signature invalid') from exc
            attempt=root['attempt']
            destinations=attempt['destinations']
            receipts=event['receipts']
            if not isinstance(receipts,dict) or set(receipts)!={d['chat'] for d in destinations}:
                raise LedgerError('both exact receipts required')
            final={}
            for d in destinations:
                chat=d['chat']; a=d['attempt']; r=receipts[chat]
                if (not isinstance(r,dict) or set(r)!={'operation','message_id','evidence'}
                        or r['operation']!=d['operation'] or not hex64(r['operation'])
                        or not integer(r['message_id'],1,2**63-1) or not hex64(r['evidence'])):
                    raise LedgerError('exact operation and receipt evidence required')
                if a['phase']=='acknowledged':
                    if r['message_id']!=a['message_id']:
                        raise LedgerError('existing receipt immutable')
                elif a['phase'] not in ('uncertain','exposed'):
                    raise LedgerError('confirmed non-delivery cannot become delivered')
                for other in state['history'].values():
                    old=other['receipts'].get(chat)
                    if old and old['message_id']==r['message_id']:
                        raise LedgerError('historical receipt target already used')
                for i,row in state['held'].items():
                    if i==ident or row['attempt'] is None: continue
                    for old in row['attempt']['destinations']:
                        if (old['chat']==chat and old['attempt']['phase']=='acknowledged'
                                and old['attempt']['message_id']==r['message_id']):
                            raise LedgerError('retained receipt target already used')
                active=state.get('attempt_state')
                if active is not None:
                    for old in active.destinations:
                        if (old.chat==chat and old.attempt.phase=='acknowledged'
                                and old.attempt.message_id==r['message_id']):
                            raise LedgerError('active receipt target already used')
                final[chat]=copy.deepcopy(r)
            if any(r['episode']==attempt['episode'] for r in state['history'].values()):
                raise LedgerError('episode already settled')
            # Followups are explicitly reviewed as unsent, never as receipts.
            followups=sorted((i for i in rows if i!=ident),key=int)
            if any(rows[i]['reason']!='pair_quarantined' or rows[i]['attempt'] is not None for i in followups):
                raise LedgerError('unexpected retained attempt')
            state['history'][ident]=dict(entry_id=root['entry']['id'],head_sha=root['head_sha'],
                episode=attempt['episode'],key=root['key'],direction=root['record']['direction'],
                receipts=final,prior_revision=previous.revision,prior_digest=previous.digest,
                source='reviewed_quarantine_fixture')
            state['reviews'][ident]=dict(root_id=event['root_id'],rows_sha=event['rows_sha'],
                 reviewed_not_sent=followups,receipts=final,signature=sig,
                 prior_revision=previous.revision,prior_digest=previous.digest)
            state['zones'][root['key']]=root['record']['direction']
            del state['blocked'][pair]
            state['clock']=event['at']
            return state
        except LedgerError:
            raise
        except (ValueError,TypeError,KeyError,IndexError,OverflowError) as exc:
            raise LedgerError('invalid reviewed quarantine event') from exc

    def review(self,expected,command,*,reviewed=False,_fault=None):
        if reviewed is not True or not isinstance(command,dict) or command.get('action')!='review_quarantine':
            raise LedgerError('explicit reviewed quarantine required')
        return self.append(expected,command,_fault=_fault)

    def fifo_view(self,expected):
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            return copy.deepcopy(dict(queue=state.get('fifo'),bound_head=state.get('bound_head'),
                settled=state.get('settled'),history=state.get('history',{}),zones=state.get('zones',{}),
                observations=state.get('observations',{}),submissions=state.get('submissions',{}),
                held=state.get('held',{}),blocked=state.get('blocked',{}),reviews=state.get('reviews',{}),
                authorized_to_send=False))
