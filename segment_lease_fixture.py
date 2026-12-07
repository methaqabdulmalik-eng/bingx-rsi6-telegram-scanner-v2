"""F.7c.4.1 bounded renewal of the same synthetic owner.

No takeover, real worker attestation, live transport, background heartbeat,
or retry after uncertain commit. A signed outstanding receipt must retain
its exact prior pin, so do not renew during intent/exposure.
"""
import hmac
from dataclasses import replace
from delta_ledger import LedgerError,integer,hex64,MAX_TTL_MS

def apply_renewal(w,state,event):
    if set(event)!={'kind','action','epoch','token','ttl','at'}:
        raise LedgerError('exact renewal fields required')
    w._guard_event(state,event)
    at=event['at']; ttl=event['ttl']
    if not integer(ttl,1000,MAX_TTL_MS) or at+ttl<=state['expiry']:
        raise LedgerError('renewal must strictly extend existing lease')
    s=state.get('attempt_state')
    if s is not None:
        if (s.scope!=w.scope or s.epoch!=state['epoch']
                or not hmac.compare_digest(s.owner,state['owner'])
                or s.expiry_ms!=state['expiry'] or s.clock_ms>state['clock']):
            raise LedgerError('nested owner or clock mismatch')
        if any(d.attempt.phase in ('intent','exposed') for d in s.destinations):
            raise LedgerError('outstanding alert evidence blocks renewal')
    if state.get('manual_active') or state.get('confirmation_active'):
        raise LedgerError('outstanding manual evidence blocks renewal')
    if any(r['phase'] in ('intent','exposed') for r in state.get('edits',{}).values()):
        raise LedgerError('outstanding edit evidence blocks renewal')
    if any(r['status']!='ack' for r in state.get('operations',{}).values()):
        raise LedgerError('outstanding legacy evidence blocks renewal')
    if s is not None:
        state['attempt_state']=replace(s,expiry_ms=at+ttl,clock_ms=at)
    state.update(expiry=at+ttl,clock=at)
    return state

def renewal_command(w,expected,token,ttl):
    if not hex64(token) or not integer(ttl,1000,MAX_TTL_MS):
        raise LedgerError('invalid renewal token or TTL')
    with w._tx() as cur:
        state,_=w._replay(cur,expected)
        return dict(kind='checkpoint',action='renew_segment_owner',
                    epoch=state['epoch'],token=token,ttl=ttl)
