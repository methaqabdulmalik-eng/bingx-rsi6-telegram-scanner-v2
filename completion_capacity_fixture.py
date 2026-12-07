"""F.7c.3.4 durable fixture opt-in completion headroom.

Derive remaining event obligations from authenticated state, enforce
after each proposed transition under the same head lock as append.
No new transport authorization, lease extension or production migration.
"""
from attempt_policy import MAX_ATTEMPTS
from timing_edit_ledger import edit_id
from delta_ledger import LedgerError,MAX_EVENT_BYTES
from segmented_fixture_ledger import SegmentedFixtureLedger,GlobalPin
from rotating_segment_ledger import RotatingSegmentLedger

UNIT=MAX_EVENT_BYTES+28

def obligations(scope,state):
    alert=0; manual=0; review=0
    active=state.get('attempt_state')
    if state.get('bound_head') and state.get('settled') is None:
        alert=2  # settlement, or quarantine plus reviewed reconciliation
        for d in active.destinations:
            a=d.attempt
            left=MAX_ATTEMPTS-a.number
            if a.phase=='pending':
                alert+=3*left+3  # initial attempts and optional edit
            elif a.phase=='intent':
                # Include cancel, which restores the attempt allowance.
                alert+=4+3*left+3
            elif a.phase=='exposed':
                alert+=1+3*left+3
            elif a.phase=='acknowledged':
                row=state.get('edits',{}).get(edit_id(scope,d.operation))
                alert+=3 if row is None else {'intent':2,'exposed':1}.get(row['phase'],0)
    # A blocked root may need independent reviewed reconciliation.
    review+=len(state.get('blocked',{}))
    copies=state.get('manual_copies',{})
    confirms=state.get('confirmations',{})
    for op,row in copies.items():
        phase=row['phase']
        if phase=='intent': manual+=2+3
        elif phase=='exposed': manual+=1+3
        elif phase in ('ack','unknown','rejected','interrupted'):
            conf=confirms.get(op)
            manual+=3 if conf is None else {'intent':2,'exposed':1}.get(conf['phase'],0)
    recovery=int(state.get('retained_evidence_rotation') is True)
    return dict(alert_events=alert,manual_events=manual,review_events=review,
                **({'recovery_events':recovery} if recovery else {}),
                reserved_events=alert+manual+review+recovery,
                reserved_bytes=(alert+manual+review+recovery)*UNIT)

def _enabled(cur,scope):
    cur.execute('SELECT 1 FROM f73_fixture.completion_guard WHERE scope=%s',(scope,))
    return cur.fetchone() is not None

def enforce(cur,w,before,event,after,remaining_events,remaining_bytes):
    if not _enabled(cur,w.scope):
        if after.get('retained_evidence_rotation'):
            raise LedgerError('retained rotation requires completion guard')
        return
    action=event.get('action')
    if action in ('settle_fifo','quarantine_head'):
        if any(r['phase'] in ('intent','exposed') for r in before.get('edits',{}).values()):
            raise LedgerError('active edit must retain its terminal outcome')
        a=before.get('attempt_state')
        if action=='quarantine_head' and a and any(d.attempt.phase=='exposed' for d in a.destinations):
            raise LedgerError('exposed alert must retain its terminal outcome')
    # Keep room for all admitted obligations. Repeated pre-exposure
    # cancellations can consume slack; another intent is then refused.
    budget=obligations(w.scope,after)
    if remaining_events<budget['reserved_events'] or remaining_bytes<budget['reserved_bytes']:
        raise LedgerError('reserved completion capacity would be consumed')

def enable_guard(w,expected,admin_connect,*,reviewed=False):
    if (type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger)
            or type(expected) is not GlobalPin or reviewed is not True
            or not callable(admin_connect)):
        raise LedgerError('explicit synthetic completion guard review required')
    from segment_history_fixture import _audit_locked
    import segmented_fixture_ledger as seg
    with w._tx(admin_connect) as cur:
        _audit_locked(w,cur,expected)
        state,total=w._replay(cur,expected)
        b=obligations(w.scope,state)
        if (seg.SEGMENT_EVENTS-(expected.revision-w._active_revision())<b['reserved_events']
                or seg.SEGMENT_BYTES-total<b['reserved_bytes']):
            raise LedgerError('insufficient capacity to activate guard')
        from mandatory_witness_fixture import freeze_config
        freeze_config(cur,w.scope)
        cur.execute('INSERT INTO f73_fixture.completion_guard(scope) VALUES(%s)',(w.scope,))
    return b

def budget_view(w,expected):
    if type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger):
        raise LedgerError('exact synthetic writer required')
    with w._tx() as cur:
        state,total=w._replay(cur,expected)
        return dict(**obligations(w.scope,state),enabled=_enabled(cur,w.scope),
                    authorized_to_send=False)
