"""F.7c.4.3 reviewed synthetic clean-owner replacement.

Trusted same-host supervisor owns actual Popen handles. The existing
fixture reviewer key models this trust; no remote attestation, descendant
termination proof, real transport, independent witness or live takeover.
"""
import hmac
import secrets
import subprocess
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from delta_ledger import LedgerError,canonical,sha,hex64,integer,MAX_TTL_MS,MAX_EVENTS
from cold_archive import _inventory
from lease_boundary_fixture import outstanding

DOMAIN='F.7c.4.3 supervised owner transition v1'

def body(scope,previous,event):
    return canonical([DOMAIN,scope,previous.revision,previous.digest,
                      {k:v for k,v in event.items() if k not in ('at','signature')}])

def _key_bytes(key):
    return key.public_bytes(Encoding.Raw,PublicFormat.Raw)

class SegmentSupervisor:
    """Trusted fixture process registration, not an arbitrary PID assertion."""
    def __init__(self,process,scope,key,*,synthetic_only=False):
        if (synthetic_only is not True or not isinstance(process,subprocess.Popen)
                or process.poll() is not None or not isinstance(scope,str)
                or not scope.startswith('fixture/') or not isinstance(key,Ed25519PrivateKey)):
            raise LedgerError('live trusted synthetic child required')
        self.process=process; self.scope=scope; self.key=key
        self.runner_id=secrets.token_hex(32)

    def _check(self,w):
        from segmented_fixture_ledger import SegmentedFixtureLedger
        from rotating_segment_ledger import RotatingSegmentLedger
        if (type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger)
                or self.scope!=w.scope
                or _key_bytes(self.key.public_key())!=_key_bytes(w.reviewer_key)):
            raise LedgerError('exact trusted segment supervisor required')

    def register(self,w,expected,token,*,reviewed=False,_fault=None):
        self._check(w)
        if reviewed is not True or self.process.poll() is not None:
            raise LedgerError('explicit live registration required')
        with w._tx() as cur:
            state,_=w._replay(cur,expected)
            cmd=dict(kind='checkpoint',action='register_segment_owner',epoch=state['epoch'],
                     token=token,runner_id=self.runner_id)
        cmd['signature']=self.key.sign(body(w.scope,expected,cmd)).hex()
        return w.append(expected,cmd,_fault=_fault)

    def replace_owner(self,w,expected,new,token,ttl,*,reviewed=False,_fault=None):
        return self._replace(w,expected,new,token,ttl,'replace_segment_owner',
                             reviewed=reviewed,_fault=_fault)

    def recover_owner(self,w,expected,new,token,ttl,*,reviewed=False,_fault=None):
        return self._replace(w,expected,new,token,ttl,'recover_segment_owner',
                             reviewed=reviewed,_fault=_fault)

    def _replace(self,w,expected,new,token,ttl,action,*,reviewed=False,_fault=None):
        self._check(w)
        if type(new) is not SegmentSupervisor: raise LedgerError('fresh supervisor required')
        new._check(w)
        status=self.process.poll()
        if (reviewed is not True or status is None or new.process.poll() is not None
                or self.process is new.process or self.runner_id==new.runner_id):
            raise LedgerError('terminated registered child and live distinct successor required')
        with w._tx() as cur:
            state,_=w._replay(cur,expected)
            cmd=dict(kind='checkpoint',action=action,
                     epoch=state['epoch']+1,old_runner=self.runner_id,
                     runner_id=new.runner_id,old_expiry=state['expiry'],
                     token=token,ttl=ttl,exit_status=status)
        cmd['signature']=self.key.sign(body(w.scope,expected,cmd)).hex()
        return w.append(expected,cmd,_fault=_fault)

def apply_owner_event(w,state,event,previous):
    action=event['action']
    common={'kind','action','epoch','at','token','runner_id','signature'}
    extra=set() if action=='register_segment_owner' else {'old_runner','old_expiry','ttl','exit_status'}
    if (action not in ('register_segment_owner','replace_segment_owner','recover_segment_owner')
            or set(event)!=common|extra or not hex64(event['runner_id'])
            or not hex64(event['token']) or not hex64(state.get('owner'))
            or not integer(event['at'],state['clock'],2**63-1-MAX_TTL_MS)
            or not integer(event['epoch'],1,MAX_EVENTS)
            or type(event['signature']) is not str or len(event['signature'])!=128):
        raise LedgerError('invalid signed ownership event')
    try: w.reviewer_key.verify(bytes.fromhex(event['signature']),body(w.scope,previous,event))
    except Exception as exc: raise LedgerError('ownership signature rejected') from exc
    if action!='recover_segment_owner' and (outstanding(state) or _inventory(w,previous,state,0)['unresolved']):
        raise LedgerError('unresolved operations block owner transition')
    s=state.get('attempt_state')
    if s is not None and (s.scope!=w.scope or s.epoch!=state['epoch']
            or s.owner!=state['owner'] or s.expiry_ms!=state['expiry']
            or s.clock_ms>state['clock']):
        raise LedgerError('nested ownership mismatch')
    at=event['at']; runner=event['runner_id']; token_hash=sha(event['token'].encode('ascii'))
    if action=='register_segment_owner':
        w._guard_event(state,event)
        if 'segment_runner' in state: raise LedgerError('owner already registered')
        state.update(segment_runner=runner,segment_runner_history=[runner],
                     segment_token_history=[token_hash],clock=at)
        return state
    if (not state.get('segment_runner') or event['old_runner']!=state['segment_runner']
            or not integer(event['old_expiry'],1,2**63-1)
            or event['old_expiry']!=state['expiry'] or at<state['expiry']
            or event['epoch']!=state['epoch']+1
            or type(event['exit_status']) is not int
            or not integer(event['ttl'],1000,MAX_TTL_MS)
            or runner in state['segment_runner_history']
            or token_hash in state['segment_token_history']
            or hmac.compare_digest(event['token'],state['owner'])):
        raise LedgerError('expired registered owner and fresh successor required')
    if action=='recover_segment_owner':
        from segment_interruption_fixture import classify_interruption
        classify_interruption(state,event,previous)
        s=state.get('attempt_state')
    state['segment_runner_history'].append(runner)
    state['segment_token_history'].append(token_hash)
    state.update(segment_runner=runner,epoch=event['epoch'],owner=event['token'],
                 expiry=at+event['ttl'],clock=at)
    if s is not None:
        state['attempt_state']=replace(s,epoch=state['epoch'],owner=state['owner'],
                                       expiry_ms=state['expiry'],clock_ms=at)
    return state

def owner_view(w,expected):
    with w._tx() as cur:
        state,_=w._replay(cur,expected)
        return dict(epoch=state['epoch'],runner_id=state.get('segment_runner'),
                    registered_owners=len(state.get('segment_runner_history',[])),
                    expiry=state['expiry'],authorized_to_send=False)
