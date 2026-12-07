"""Synthetic per-bot cooldown within ONE immutable attempt scope.

All confirmed rejections in this particular fixture represent 429. Other
rejections, multiple episodes/scopes, manual publishing and production bot-wide
coordination are not implemented. No network or live authorization.
"""
from dataclasses import asdict
import hashlib
import hmac
from attempt_postgres_ledger import AttemptPostgresLedger
from attempt_replay import ready_for_settlement
from delta_ledger import LedgerError, canonical


class CooldownAttemptLedger(AttemptPostgresLedger):
    def __init__(self,connect,scope,key,public_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,public_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3b.2b.1 shared fixture cooldown',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['attempt-cooldown-v1-genesis',self.scope]),
                        hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['attempt-cooldown-v1-event',self.scope,rev,previous])

    def _apply_event(self,state,event,previous):
        kind=event.get('event_kind')
        action=event.get('action')
        if event.get('kind')=='checkpoint' and action=='attempt':
            if kind in ('intent','expose') and event.get('at',-1)<state.get('bot_retry_at_ms',0):
                raise LedgerError('shared synthetic 429 cooldown active')
            if kind=='confirmed_rejection':
                delay=event.get('retry_after_ms')
                if type(delay) is not int or not 1000<=delay<=86400000 or delay%1000:
                    raise LedgerError('positive fixture 429 retry interval required')
        result=super()._apply_event(state,event,previous)
        # Only after exact signed evidence and state transition are validated.
        if event.get('kind')=='checkpoint' and action=='attempt' and kind=='confirmed_rejection':
            result['bot_retry_at_ms']=max(result.get('bot_retry_at_ms',0),
                                          event['at']+event['retry_after_ms'])
        return result

    def inspect(self,expected):
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            s=state.get('attempt_state')
            return dict(owner_present=state['owner'] is not None,
                        epoch=state['epoch'],expiry=state['expiry'],clock=state['clock'],
                        episode=s.episode if s else None,
                        destinations=[asdict(d) for d in s.destinations] if s else [],
                        initial_acks_complete=ready_for_settlement(s) if s else False,
                        bot_retry_at_ms=state.get('bot_retry_at_ms',0),
                        authorized_to_send=False)
