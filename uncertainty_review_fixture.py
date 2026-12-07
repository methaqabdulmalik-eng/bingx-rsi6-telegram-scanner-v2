"""Read-only synthetic uncertainty review inventory; never authorizes effects."""
from dataclasses import asdict
from delta_ledger import LedgerError, canonical, sha
from segmented_fixture_ledger import SegmentedFixtureLedger, GlobalPin
from rotating_segment_ledger import RotatingSegmentLedger
from segment_history_fixture import audit_history

def _collect(state):
    rows=[]
    def add(kind, ident, phase, row):
        rows.append(dict(kind=kind, identity_sha=sha(canonical([kind, ident])),
                         phase=phase, row_sha=sha(canonical(row))))
    active=state.get('attempt_state')
    if active is not None:
        for d in active.destinations:
            if d.attempt.phase in ('intent','exposed','uncertain'):
                add('alert',d.operation,d.attempt.phase,asdict(d))
    for ident in sorted(set(state.get('blocked',{}).values())):
        root=state['held'][ident]
        for d in root['attempt']['destinations']:
            if d['attempt']['phase']!='acknowledged':
                add('quarantine',d['operation'],d['attempt']['phase'],d)
    for ident,row in state.get('manual_state',{}).get('manual',{}).get('records',{}).items():
        if row['status'] in ('in_flight','uncertain'):
            add('manual_record',ident,row['status'],row)
    for kind,table,phases in (
        ('copy','manual_copies',('intent','exposed','unknown','interrupted')),
        ('confirmation','confirmations',('intent','exposed','unknown')),
        ('edit','edits',('intent','exposed','unknown')),
    ):
        for ident,row in state.get(table,{}).items():
            if row['phase'] in phases:
                add(kind,ident,row['phase'],row)
    for ident,row in state.get('operations',{}).items():
        if row['status']!='ack':
            add('legacy',ident,row['status'],row)
    return sorted(rows,key=lambda r:(r['kind'],r['identity_sha'],r['phase'],r['row_sha']))

def review_inventory(w,pin,*,reviewed=False):
    if (reviewed is not True or type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger)
            or type(pin) is not GlobalPin):
        raise LedgerError('explicit exact synthetic review required')
    audit_history(w,pin,reviewed=True)
    with w._tx() as cur:
        state,_=w._replay(cur,pin)
        rows=_collect(state)
        return dict(revision=pin.revision,digest=pin.digest,rows=rows,
                    inventory_sha=sha(canonical([w.scope,pin.revision,pin.digest,rows])),
                    authorized_to_send=False,authorized_to_delete=False,
                    authorized_to_release=False)
