"""F.7c.4.2 opt-in synthetic safe-boundary lease policy.

Caller-driven tick and automatic preflight before new work. No running
timer, live transport, real provider response-time guarantee or takeover.
"""
from delta_ledger import LedgerError,integer,MAX_TTL_MS

class LeaseDeferred(LedgerError):
    """Known precommit denial; current evidence/pin remains usable."""

def _validate(ttl,renew_before,exposure_min):
    if (not integer(ttl,1000,MAX_TTL_MS)
            or not integer(renew_before,1000,ttl-1)
            or not integer(exposure_min,1000,renew_before)):
        raise LedgerError('invalid synthetic lease timing policy')

def policy(cur,scope):
    cur.execute('SELECT ttl,renew_before,exposure_min FROM f73_fixture.lease_policy WHERE scope=%s',(scope,))
    row=cur.fetchone()
    if row is not None: _validate(*row)
    return row

def outstanding(state):
    s=state.get('attempt_state')
    return bool((s and any(d.attempt.phase in ('intent','exposed') for d in s.destinations))
                or state.get('manual_active') or state.get('confirmation_active')
                or any(r['phase'] in ('intent','exposed') for r in state.get('edits',{}).values())
                or any(r['status']!='ack' for r in state.get('operations',{}).values()))

def enable_policy(w,expected,admin_connect,*,ttl=120000,renew_before=20000,
                  exposure_min=5000,reviewed=False):
    from segmented_fixture_ledger import SegmentedFixtureLedger,GlobalPin
    from rotating_segment_ledger import RotatingSegmentLedger
    from completion_capacity_fixture import _enabled,obligations,UNIT
    from segment_history_fixture import _audit_locked
    import segmented_fixture_ledger as seg
    _validate(ttl,renew_before,exposure_min)
    if (reviewed is not True or type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger)
            or type(expected) is not GlobalPin or not callable(admin_connect)):
        raise LedgerError('explicit synthetic lease policy review required')
    with w._tx(admin_connect) as cur:
        _audit_locked(w,cur,expected)
        state,total=w._replay(cur,expected)
        now=w._now(cur)
        if (not _enabled(cur,w.scope) or not state['owner']
                or not integer(now,state['clock'],state['expiry']-1)
                or outstanding(state)):
            raise LedgerError('active owner, completion guard and safe boundary required')
        b=obligations(w.scope,state)
        if (seg.SEGMENT_EVENTS-(expected.revision-w._active_revision())<b['reserved_events']+1
                or seg.SEGMENT_BYTES-total<b['reserved_bytes']+UNIT):
            raise LedgerError('renewal headroom unavailable')
        from mandatory_witness_fixture import freeze_config
        freeze_config(cur,w.scope)
        cur.execute('INSERT INTO f73_fixture.lease_policy(scope,ttl,renew_before,exposure_min) VALUES(%s,%s,%s,%s)',
                    (w.scope,ttl,renew_before,exposure_min))

def event_margin(event,p):
    if p is None: return 0
    action=event.get('action')
    phase=event.get('event_kind') if action=='attempt' else event.get('phase')
    if action=='advance_fifo': return p[1]
    if action in ('attempt','manual_copy','manual_confirmation','timing_edit'):
        if phase=='intent': return p[1]
        if phase=='expose': return p[2]
    return 0

def enforce_margin(expiry,now,margin):
    if margin and expiry-now<margin:
        raise LeaseDeferred('insufficient lease margin for new intent or exposure')

def boundary(c,token,*,tick=False,_fault=None,_rotation_fault=None):
    # Called with the controller's RLock held. The exact head check
    # and append-time margin guard remain authoritative across processes.
    with c.w._tx() as cur:
        state,_=c.w._replay(cur,c.pin)
        p=policy(cur,c.w.scope)
        if p is None:
            if tick: raise LedgerError('lease policy required')
            return 'disabled'
        now=c.w._now(cur)
        c.w._guard_event(state,dict(at=now,epoch=state['epoch'],token=token))
        if state['expiry']-now>p[1]: return 'not_due'
        if outstanding(state):
            if tick: return 'deferred'
            raise LeaseDeferred('outstanding evidence blocks proactive renewal')
    c.renew(token,p[0],reviewed=True,_fault=_fault,_rotation_fault=_rotation_fault)
    return 'renewed'
