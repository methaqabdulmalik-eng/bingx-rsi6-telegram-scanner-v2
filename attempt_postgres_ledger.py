"""F.7c.1b.3b.1 — isolated PostgreSQL attempt replay, no transport.
Trusted fixture signer models exact classified provider evidence. It is NOT a
Telegram attestation, and no code here sends messages or authorizes live retry.
"""
from dataclasses import asdict
import hashlib
import hmac
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from delta_ledger import LedgerError, canonical, sha, hex64, integer, MAX_TTL_MS
from postgres_ledger import PostgresLedger
from attempt_replay import initialize, apply, OUTCOMES, ready_for_settlement


def evidence_body(scope, previous, command):
    """Exact signed binding, excluding only DB-assigned time and signature."""
    return canonical(['F.7c.1b.3b.1-fixture-evidence',scope,previous.revision,
                      previous.digest,{k:v for k,v in command.items()
                                       if k not in ('at','signature')}])


class AttemptPostgresLedger(PostgresLedger):
    def __init__(self,connect,scope,key,public_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,synthetic_only=synthetic_only)
        if not isinstance(public_key,Ed25519PublicKey):
            raise LedgerError('trusted fixture evidence public key required')
        self.public_key=public_key
        self.key=hmac.new(self.key,b'F.7c.1b.3b.1'+public_key.public_bytes(
                         Encoding.Raw,PublicFormat.Raw),hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['attempt-v1-genesis',self.scope]),
                        hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['attempt-v1-event',self.scope,rev,previous])

    def _apply_event(self,state,event,previous):
        # All attempt commands use the existing checkpoint event final-clock
        # guard. Base claims retain the existing ownership checks.
        if event.get('kind')=='claim':
            if 'attempt_state' in state:
                raise LedgerError('no owner replacement')
            return super()._apply_event(state,event,previous)
        try:
            if event.get('kind')!='checkpoint':
                raise LedgerError('unsupported fixture event')
            at=event['at']
            if (not integer(at,state['clock'],2**63-1-MAX_TTL_MS)
                    or state['owner'] is None or at>=state['expiry']
                    or not integer(event['epoch'],1,16384)
                    or event['epoch']!=state['epoch'] or not hex64(event['token'])
                    or not hmac.compare_digest(event['token'],state['owner'])):
                raise LedgerError('exact active owner and provider clock required')
            common={'kind','action','epoch','token','at'}
            action=event['action']
            if action=='start':
                if set(event)!=common|{'episode','payloads'} or 'attempt_state' in state:
                    raise LedgerError('one immutable episode per fixture scope')
                result=initialize(self.scope,event['episode'],state['epoch'],
                                  state['owner'],state['expiry'],at,event['payloads'])
            elif action=='attempt':
                if 'attempt_state' not in state:
                    raise LedgerError('missing episode')
                s=state['attempt_state']
                fields={'event_kind','destination','operation','generation','payload_sha'}
                kind=event['event_kind']
                extras=set()
                if kind in OUTCOMES:
                    extras={'signature','evidence'}
                    if kind=='ack': extras.add('message_id')
                    if kind=='confirmed_rejection': extras.add('retry_after_ms')
                if set(event)!=common|fields|extras:
                    raise LedgerError('exact command shape required')
                inner=dict(kind=kind,scope=self.scope,episode=s.episode,
                           epoch=s.epoch,owner=s.owner,at=at,
                           **{k:event[k] for k in fields-{'event_kind'}})
                inner.update({k:event[k] for k in extras-{'signature'}})
                def verify_evidence(_inner):
                    sig=event['signature']
                    if type(sig) is not str or len(sig)!=128:
                        return False
                    try:
                        self.public_key.verify(bytes.fromhex(sig),
                                               evidence_body(self.scope,previous,event))
                        return True
                    except Exception:
                        return False
                result=apply(s,inner,verify_evidence=verify_evidence)
            else:
                raise LedgerError('unsupported action')
            state['attempt_state']=result
            state['clock']=at
            return state
        except LedgerError:
            raise
        except (ValueError,TypeError,KeyError,OverflowError) as exc:
            raise LedgerError('attempt event rejected') from exc

    def inspect(self,expected):
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            s=state.get('attempt_state')
            return dict(owner_present=state['owner'] is not None,
                        epoch=state['epoch'],expiry=state['expiry'],clock=state['clock'],
                        episode=s.episode if s else None,
                        destinations=[asdict(d) for d in s.destinations] if s else [],
                        initial_acks_complete=ready_for_settlement(s) if s else False,
                        authorized_to_send=False)
