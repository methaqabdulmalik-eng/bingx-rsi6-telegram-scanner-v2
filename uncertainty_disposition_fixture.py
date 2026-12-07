"""Append-only signed retention decisions for terminal synthetic uncertainty.

A review is not provider proof. No ACK, release, resend or history deletion.
"""
import copy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from delta_ledger import LedgerError,canonical,sha,hex64
from uncertainty_review_fixture import _collect
from segmented_fixture_ledger import SegmentedFixtureLedger,GlobalPin
from rotating_segment_ledger import RotatingSegmentLedger
from segment_history_fixture import audit_history
from lease_boundary_fixture import outstanding

DOMAIN='F.7c.6.3b signed retention v1'
MAX_REVIEWS=1024

def review_body(scope,pin,command):
    return canonical([DOMAIN,scope,pin.revision,pin.digest,
                      {k:v for k,v in command.items() if k not in ('at','signature')}])

def _inventory_hash(scope,pin,rows):
    return sha(canonical([scope,pin.revision,pin.digest,rows]))

def _eligible(state,row):
    kind=row['kind']; phase=row['phase']
    if kind in ('alert','quarantine','manual_record'):
        return phase=='uncertain'
    if kind in ('edit','confirmation'):
        return phase=='unknown'
    if kind=='copy':
        if phase=='unknown': return True
        if phase=='interrupted':
            records=state.get('manual_state',{}).get('manual',{}).get('records',{})
            for op,copy_row in state.get('manual_copies',{}).items():
                if sha(canonical(['copy',op]))==row['identity_sha']:
                    ids=copy_row['ids']
                    return bool(ids) and all(records[str(i)]['status']=='uncertain' for i in ids)
    return False

def apply_retention(w,state,event,previous):
    fields={'kind','action','epoch','token','at','inventory_sha','target',
            'disposition','evidence_sha','signature'}
    try:
        if (type(previous) is not GlobalPin or set(event)!=fields
                or event['kind']!='checkpoint' or event['action']!='review_uncertainty_retention'
                or event['disposition']!='retain_unknown' or not hex64(event['evidence_sha'])
                or event['evidence_sha']=='0'*64):
            raise LedgerError('exact retention decision required')
        w._guard_event(state,event)
        if not state.get('segment_runner') or outstanding(state):
            raise LedgerError('registered safe boundary required')
        rows=_collect(state)
        target=event['target']
        if (type(target) is not dict or target not in rows
                or event['inventory_sha']!=_inventory_hash(w.scope,previous,rows)
                or not _eligible(state,target)):
            raise LedgerError('exact terminal uncertainty required')
        ident=sha(canonical(target))
        saved=state.get('uncertainty_dispositions',{})
        if ident in saved or len(saved)>=MAX_REVIEWS:
            raise LedgerError('duplicate review or review capacity exhausted')
        sig=event['signature']
        if type(sig) is not str or len(sig)!=128:
            raise LedgerError('invalid reviewer signature')
        w.reviewer_key.verify(bytes.fromhex(sig),review_body(w.scope,previous,event))
        state.setdefault('uncertainty_dispositions',{})[ident]=dict(
            target=copy.deepcopy(target),disposition='retain_unknown',
            evidence_sha=event['evidence_sha'],inventory_sha=event['inventory_sha'],
            signature=sig,prior_revision=previous.revision,prior_digest=previous.digest,
            epoch=event['epoch'],at=event['at'])
        state['clock']=event['at']
        return state
    except LedgerError:
        raise
    except Exception as exc:
        raise LedgerError('retention decision rejected') from exc

def _guard(w,pin,reviewed):
    if (reviewed is not True or type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger)
            or type(pin) is not GlobalPin):
        raise LedgerError('explicit isolated exact-pin review required')

def record_retention(w,pin,token,target,evidence_sha,reviewer,*,reviewed=False,_fault=None):
    _guard(w,pin,reviewed)
    if (not isinstance(reviewer,Ed25519PrivateKey)
            or reviewer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=
               w.reviewer_key.public_bytes(Encoding.Raw,PublicFormat.Raw)):
        raise LedgerError('independent reviewer required')
    audit_history(w,pin,reviewed=True)
    with w._tx() as cur:
        state,_=w._replay(cur,pin)
        cmd=dict(kind='checkpoint',action='review_uncertainty_retention',
                 epoch=state['epoch'],token=token,target=copy.deepcopy(target),
                 inventory_sha=_inventory_hash(w.scope,pin,_collect(state)),
                 disposition='retain_unknown',evidence_sha=evidence_sha)
    cmd['signature']=reviewer.sign(review_body(w.scope,pin,cmd)).hex()
    return w.append(pin,cmd,_fault=_fault)

def disposition_view(w,pin,*,reviewed=False):
    _guard(w,pin,reviewed)
    audit_history(w,pin,reviewed=True)
    with w._tx() as cur:
        state,_=w._replay(cur,pin)
        return dict(reviews=copy.deepcopy(state.get('uncertainty_dispositions',{})),
                    authorized_to_send=False,authorized_to_release=False,
                    authorized_to_delete=False)
