"""Synthetic confirmation lifecycle and conservative reviewed interruption recovery.
No live provider evidence, automatic resend, owner takeover or new send authority.
"""
import copy
import hashlib
import hmac
from manual_copy_ledger import ManualCopyLedger
from reviewed_quarantine_ledger import review_body
from attempt_postgres_ledger import evidence_body
from delta_ledger import LedgerError,canonical,sha,integer,hex64

def confirmation_payload(state,op):
    row=state['manual_copies'].get(op)
    if not row or row['phase'] not in ('ack','unknown','rejected','interrupted'):
        raise LedgerError('terminal copy required')
    records=state['manual_state']['manual']['records']
    statuses={records[str(i)]['status'] for i in row['ids']}
    labels={'acknowledged':'✅ Published to VIP','failed':'❌ VIP publish failed',
            'uncertain':'⚠️ VIP publish outcome uncertain; check channel before resending'}
    if len(statuses)!=1 or next(iter(statuses)) not in labels:
        raise LedgerError('terminal source states required')
    return dict(chat_id=state['manual_state']['manual']['owner'],
                text=labels[next(iter(statuses))]+'. Source message ID(s): '+', '.join(map(str,row['ids'])))

class ManualConfirmationLedger(ManualCopyLedger):
    def __init__(self,connect,scope,key,public_key,reviewer_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,public_key,reviewer_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3c.2b confirmation recovery',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['manual-confirm-v1-genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['manual-confirm-v1-event',self.scope,rev,previous])

    def _confirmation_targets(self,state):
        return {r['message_id'] for r in state.get('confirmations',{}).values() if r['phase']=='ack'}

    def _batch(self,state,now):
        if state.get('confirmation_active') is not None:
            return []
        return super()._batch(state,now)

    def _verify_signature(self,key,event,previous,body):
        sig=event.get('signature')
        if type(sig) is not str or len(sig)!=128:
            raise LedgerError('invalid fixture signature')
        key.verify(bytes.fromhex(sig),body(self.scope,previous,event))

    def _manual_blocks_alert(self,state):
        return bool(state.get('manual_active') or state.get('confirmation_active'))

    def _apply_event(self,state,event,previous):
        if event.get('kind')!='checkpoint':
            return super()._apply_event(state,event,previous)
        action=event.get('action')
        if action=='attempt':
            if event.get('event_kind') in ('intent','expose') and self._manual_blocks_alert(state):
                raise LedgerError('interrupted manual operation requires review')
            if (event.get('event_kind')=='ack' and event.get('destination')==state['chats']['owner']
                    and event.get('message_id') in self._confirmation_targets(state)):
                raise LedgerError('confirmation receipt already used')
        if action=='review_quarantine':
            r=event.get('receipts')
            if isinstance(r,dict):
                p=r.get(state['chats']['owner'])
                if isinstance(p,dict) and p.get('message_id') in self._confirmation_targets(state):
                    raise LedgerError('confirmation receipt already used')
        if action=='manual_ingest' and state.get('confirmation_active'):
            raise LedgerError('active confirmation requires review')
        if action not in ('manual_confirmation','manual_interruption'):
            result=super()._apply_event(state,event,previous)
            if action=='bind_fifo':
                state.update(confirmations={},confirmation_active=None,manual_reviews=[])
            return result
        try:
            self._guard_event(state,event)
            common={'kind','action','epoch','token','at','op'}
            op=event['op']
            if not hex64(op): raise LedgerError('invalid parent operation')
            rows=state['confirmations']
            if action=='manual_interruption':
                if set(event)!=common|{'target','row_sha','signature'}:
                    raise LedgerError('exact interruption review fields required')
                target=event['target']
                if target not in ('copy','confirmation'): raise LedgerError('invalid target')
                active='manual_active' if target=='copy' else 'confirmation_active'
                table=state['manual_copies'] if target=='copy' else rows
                row=table.get(op)
                if (state[active]!=op or not row or row['phase'] not in ('intent','exposed')
                        or event['row_sha']!=sha(canonical(row))):
                    raise LedgerError('exact interrupted operation required')
                self._verify_signature(self.reviewer_key,event,previous,review_body)
                old_phase=row['phase']
                if target=='copy':
                    for i in row['ids']:
                        state['manual_state']['manual']['records'][str(i)]['status']='uncertain' if old_phase=='exposed' else 'failed'
                    row['phase']='interrupted'
                else:
                    row['phase']='unknown' if old_phase=='exposed' else 'deferred'
                state[active]=None
                state['manual_reviews'].append(dict(target=target,op=op,prior_phase=old_phase,
                    row_sha=event['row_sha'],signature=event['signature'],
                    prior_revision=previous.revision,prior_digest=previous.digest))
            else:
                phase=event['phase']; fields=common|{'phase'}
                row=rows.get(op)
                if phase=='intent':
                    if (set(event)!=fields|{'payload'} or row is not None
                            or state['manual_active'] is not None or state['confirmation_active'] is not None
                            or event['payload']!=confirmation_payload(state,op)):
                        raise LedgerError('exact unique terminal copy confirmation required')
                    rows[op]=dict(phase='intent',payload=copy.deepcopy(event['payload']))
                    state['confirmation_active']=op
                elif phase in ('expose','deferred'):
                    if (set(event)!=fields or not row or row['phase']!='intent'
                            or state['confirmation_active']!=op):
                        raise LedgerError('confirmation intent required')
                    if phase=='expose':
                        if event['at']<state.get('bot_retry_at_ms',0):
                            raise LedgerError('shared cooldown active')
                        row['phase']='exposed'
                    else:
                        row['phase']='deferred'; state['confirmation_active']=None
                elif phase in ('ack','unknown','rate_limited','rejected'):
                    if (set(event)!=fields|{'outcome','signature'} or not row or row['phase']!='exposed'
                            or state['confirmation_active']!=op):
                        raise LedgerError('exact exposed confirmation required')
                    out=event['outcome']
                    if not isinstance(out,dict) or out.get('kind')!=phase:
                        raise LedgerError('invalid outcome')
                    self._verify_signature(self.public_key,event,previous,evidence_body)
                    if phase=='ack':
                        mid=out.get('message_id')
                        if (set(out)!={'kind','message_id'} or not integer(mid,1,2**63-1)
                                or mid in self._confirmation_targets(state)
                                or mid in self._alert_targets(state,state['chats']['owner'])
                                or str(mid) in state['manual_state']['manual']['records']):
                            raise LedgerError('invalid or reused confirmation receipt')
                        row['message_id']=mid
                    elif phase=='rate_limited':
                        if set(out)!={'kind','retry_after'} or not integer(out['retry_after'],1,86400):
                            raise LedgerError('invalid confirmed 429')
                        state['bot_retry_at_ms']=max(state.get('bot_retry_at_ms',0),event['at']+1000*out['retry_after'])
                    elif set(out)!={'kind'}:
                        raise LedgerError('invalid confirmation outcome')
                    row.update(phase=phase,outcome=copy.deepcopy(out),signature=event['signature'])
                    state['confirmation_active']=None
                else:
                    raise LedgerError('invalid confirmation phase')
            state['clock']=event['at']
            return state
        except LedgerError:
            raise
        except Exception as exc:
            raise LedgerError('invalid manual confirmation/recovery event') from exc

    def next_confirmation(self,expected,token):
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            now=self._now(cur)
            self._guard_event(state,dict(at=now,epoch=state['epoch'],token=token))
            if state['manual_active'] or state['confirmation_active'] or now<state.get('bot_retry_at_ms',0):
                return None
            for op,row in state['manual_copies'].items():
                if op not in state['confirmations'] and row['phase'] in ('ack','unknown','rejected','interrupted'):
                    payload=confirmation_payload(state,op)
                    return dict(kind='checkpoint',action='manual_confirmation',epoch=state['epoch'],
                                token=token,op=op,phase='intent',payload=payload)
            return None

    def confirmation_view(self,expected):
        with self._tx() as cur:
            s,_=self._replay(cur,expected)
            return copy.deepcopy(dict(active=s.get('confirmation_active'),confirmations=s.get('confirmations',{}),
                      reviews=s.get('manual_reviews',[]),authorized_to_send=False))
