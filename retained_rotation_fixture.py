"""F.7c.4.5 explicitly reviewed retained-evidence rotation.

Only authenticated terminal uncertainty can cross a rotation. No
quarantine release, invented receipt, deletion or authorization to send.
"""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from delta_ledger import LedgerError,canonical,sha
from cold_archive import _inventory
from lease_boundary_fixture import outstanding

DOMAIN='F.7c.4.5 retained evidence policy v1'
ALLOWED={'quarantine','unresolved_manual_record','unresolved_optional_edit','unresolved_confirmation'}

def rotation_allowed(w,pin,state,total):
    unresolved=set(_inventory(w,pin,state,total)['unresolved'])
    if not unresolved and not state.get('retained_evidence_rotation'):
        return True
    if not state.get('retained_evidence_rotation'):
        return False
    if (unresolved-ALLOWED or outstanding(state)
            or any(r['status']!='ack' for r in state.get('operations',{}).values())):
        return False
    held=state.get('held',{})
    for pair,ident in state.get('blocked',{}).items():
        root=held.get(ident)
        if (not root or root['key'].casefold()!=pair
                or root['reason']!='unresolved_delivery' or not root.get('attempt')
                or root['head_sha']!=sha(canonical(root['entry']))):
            return False
    for row in held.values():
        a=row.get('attempt')
        if row['head_sha']!=sha(canonical(row['entry'])): return False
        if a is not None:
            phases=[d['attempt']['phase'] for d in a['destinations']]
            if len(phases)!=2 or any(p not in ('acknowledged','uncertain','exhausted') for p in phases):
                return False
    copies=state.get('manual_copies',{})
    for ident,r in state.get('manual_state',{}).get('manual',{}).get('records',{}).items():
        if r['status']=='uncertain':
            if not any(row['phase'] in ('unknown','interrupted')
                       and ident in {str(i) for i in row['ids']} for row in copies.values()):
                return False
    return True

def body(scope,pin,event):
    return canonical([DOMAIN,scope,pin.revision,pin.digest,
                      {k:v for k,v in event.items() if k not in ('at','signature')}])

def apply_policy(w,state,event,previous):
    if (set(event)!={'kind','action','epoch','token','at','signature'}
            or state.get('retained_evidence_rotation')
            or not state.get('segment_runner')
            or outstanding(state)
            or _inventory(w,previous,state,0)['unresolved']):
        raise LedgerError('registered quiescent owner and fresh policy required')
    w._guard_event(state,event)
    try:
        w.reviewer_key.verify(bytes.fromhex(event['signature']),body(w.scope,previous,event))
    except Exception as exc:
        raise LedgerError('retained-evidence policy signature rejected') from exc
    state['retained_evidence_rotation']=True
    state['clock']=event['at']
    return state

def enable_retained_rotation(w,pin,token,reviewer,*,reviewed=False,_fault=None):
    from segmented_fixture_ledger import SegmentedFixtureLedger,GlobalPin
    from rotating_segment_ledger import RotatingSegmentLedger
    from segment_history_fixture import audit_history
    from completion_capacity_fixture import _enabled
    if (reviewed is not True or type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger)
            or type(pin) is not GlobalPin or not isinstance(reviewer,Ed25519PrivateKey)
            or reviewer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=
               w.reviewer_key.public_bytes(Encoding.Raw,PublicFormat.Raw)):
        raise LedgerError('explicit independent retained-evidence review required')
    audit_history(w,pin,reviewed=True)
    with w._tx() as cur:
        state,_=w._replay(cur,pin)
        if not _enabled(cur,w.scope): raise LedgerError('completion guard required')
        cmd=dict(kind='checkpoint',action='enable_retained_rotation',epoch=state['epoch'],token=token)
    cmd['signature']=reviewer.sign(body(w.scope,pin,cmd)).hex()
    return w.append(pin,cmd,_fault=_fault)
