"""F.7c.4.4 conservative interruption classification on reviewed takeover.

Only replayed durable evidence is classified; no provider receipt is
invented. A previously exposed request may have succeeded.
"""
from dataclasses import asdict,replace
from attempt_policy import transition
from delta_ledger import LedgerError,canonical,sha
from lease_boundary_fixture import outstanding

def classify_interruption(state,event,previous):
    if any(r['status']!='ack' for r in state.get('operations',{}).values()):
        raise LedgerError('legacy unresolved operation requires separate recovery')
    changes=[]
    def retain(target,op,phase,result,row):
        changes.append(dict(target=target,operation=op,prior_phase=phase,
                            result=result,row_sha=sha(canonical(row))))
    s=state.get('attempt_state')
    if s is not None:
        ds=[]
        for d in s.destinations:
            phase=d.attempt.phase
            if phase in ('intent','exposed'):
                if not state.get('bound_head') or state.get('settled') is not None:
                    raise LedgerError('orphan alert attempt')
                kind='cancel_before_exposure' if phase=='intent' else 'unknown'
                a=transition(d.attempt,kind,event['at'])
                retain('alert',d.operation,phase,a.phase,asdict(d))
                d=replace(d,attempt=a)
            ds.append(d)
        state['attempt_state']=replace(s,destinations=tuple(ds))
    copies=state.get('manual_copies',{})
    active=state.get('manual_active')
    records=state.get('manual_state',{}).get('manual',{}).get('records',{})
    in_flight={str(i) for i,r in records.items() if r['status']=='in_flight'}
    if {op for op,r in copies.items() if r['phase'] in ('intent','exposed')} != ({active} if active else set()):
        raise LedgerError('orphan manual copy')
    if active:
        row=copies[active]; phase=row['phase']
        if in_flight!={str(i) for i in row['ids']} or row.get('receipts'):
            raise LedgerError('manual interruption record mismatch')
        status='uncertain' if phase=='exposed' else 'failed'
        retain('copy',active,phase,status,row)
        for i in row['ids']: records[str(i)]['status']=status
        row['phase']='interrupted'
        state['manual_active']=None
    elif in_flight:
        raise LedgerError('orphan in-flight manual record')
    confirmations=state.get('confirmations',{})
    active=state.get('confirmation_active')
    if {op for op,r in confirmations.items() if r['phase'] in ('intent','exposed')} != ({active} if active else set()):
        raise LedgerError('orphan confirmation')
    if active:
        row=confirmations[active]; phase=row['phase']
        result='unknown' if phase=='exposed' else 'deferred'
        retain('confirmation',active,phase,result,row)
        row['phase']=result
        state['confirmation_active']=None
    for op,row in state.get('edits',{}).items():
        phase=row['phase']
        if phase in ('intent','exposed'):
            result='unknown' if phase=='exposed' else 'deferred'
            retain('edit',op,phase,result,row)
            row['phase']=result
    if outstanding(state):
        raise LedgerError('interruption left an outstanding operation')
    state.setdefault('segment_recoveries',[]).append(dict(
        previous_revision=previous.revision,previous_digest=previous.digest,
        old_epoch=state['epoch'],new_epoch=event['epoch'],old_runner=event['old_runner'],
        new_runner=event['runner_id'],exit_status=event['exit_status'],
        changes=changes,signature=event['signature']))
    return state

def recovery_view(w,expected):
    import copy
    with w._tx() as cur:
        s,_=w._replay(cur,expected)
        return dict(recoveries=copy.deepcopy(s.get('segment_recoveries',[])),
                    authorized_to_send=False)
