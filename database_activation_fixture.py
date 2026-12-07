"""F.7c.5.4.3b reviewed synthetic activation through an owner-only gate.

Target retains application CONNECT/ACL quarantine. Only trusted local
fixture administrator adapter may write. No actual transport or source
provider credential revocation; no remote termination attestation.
"""
import copy
from delta_ledger import LedgerError,Pin,canonical,sha
from segmented_fixture_ledger import SegmentedFixtureLedger,GlobalPin
from rotating_segment_ledger import RotatingSegmentLedger
from segmented_backup_fixture import _open_bundle,_un64
from segmented_restore_fixture import QuarantinedTarget,audit_restored
from segment_owner_fixture import SegmentSupervisor,body
from global_pin_witness_fixture import GlobalPinWitness,config_locked
from mandatory_witness_fixture import bind
from database_fence_fixture import fence_view,db_identity,read_locked,replace_locked
from completion_capacity_fixture import obligations,UNIT
import segmented_fixture_ledger as seg

def open_target(doc,target,store,ledger_key,public_key,reviewer_key,p):
    options=dict(base=Pin(*doc['base']),store=store,blob=_un64(doc['checkpoint']),
                 signature=doc['checkpoint_signature'],reviewed=True,synthetic_only=True)
    args=(target.audit_connect,doc['scope'],ledger_key,public_key,reviewer_key)
    if doc['rotations']:
        last=doc['rotations'][-1]
        return RotatingSegmentLedger(*args,rotation=GlobalPin(last[0],last[1]),expected=p,**options)
    return SegmentedFixtureLedger(*args,**options)

def begin_activation(data,v,target,store,ledger_key,public_key,reviewer_key,key,
                     old,new,token,ttl,*,reviewed=False):
    if (reviewed is not True or type(v) is not GlobalPinWitness
            or type(target) is not QuarantinedTarget
            or type(old) is not SegmentSupervisor or type(new) is not SegmentSupervisor
            or old.process is new.process or old.runner_id==new.runner_id
            or old.process.poll() is None or new.process.poll() is not None):
        raise LedgerError('terminated registered child and live distinct successor required')
    f=fence_view(v)
    if f is None or f['status']!='quarantined' or f['backup_sha']!=sha(data):
        raise LedgerError('exact quarantined fence required')
    p,pending,config=v.evidence()
    if pending is not None or f['pin']!=[p.revision,p.digest]:
        raise LedgerError('exact confirmed activation predecessor required')
    report=audit_restored(data,v,target,store,ledger_key,public_key,reviewer_key,key,reviewed=True)
    if report['unresolved']: raise LedgerError('unresolved operations block activation')
    doc=_open_bundle(v.scope,p,data,reviewer_key,key)
    w=open_target(doc,target,store,ledger_key,public_key,reviewer_key,p)
    old._check(w); new._check(w)
    bind(w,p,v,reviewed=True)
    with w._tx() as primary:
        state,total=w._replay(primary,p)
        if db_identity(primary)!=f['target'] or config_locked(w,primary)!=config:
            raise LedgerError('activation target identity or configuration mismatch')
        cmd=dict(kind='checkpoint',action='replace_segment_owner',
                 epoch=state['epoch']+1,old_runner=old.runner_id,
                 runner_id=new.runner_id,old_expiry=state['expiry'],
                 token=token,ttl=ttl,exit_status=old.process.poll())
        cmd['signature']=old.key.sign(body(w.scope,p,cmd)).hex()
        trial=copy.deepcopy(state)
        event=dict(cmd,at=w._now(primary))
        w._apply_event(trial,event,p)
        reserve=obligations(w.scope,trial)
        if (p.revision>=seg.GLOBAL_LIMIT
                or seg.SEGMENT_EVENTS-(p.revision-w._active_revision())<1+reserve['reserved_events']
                or seg.SEGMENT_BYTES-total<len(canonical(event))+28+reserve['reserved_bytes']):
            raise LedgerError('activation recovery capacity unavailable')
        with v._tx() as cur:
            a,b,c,_=v._read(cur)
            if (a,b,c)!=(p,None,config) or read_locked(v,cur)!=f:
                raise LedgerError('activation witness changed')
            activation=dict(command_sha=sha(canonical(cmd)),owner_epoch=cmd['epoch'],
                            runner=new.runner_id,token_sha=sha(token.encode('ascii')))
            replace_locked(v,cur,f,dict(f,epoch=3,status='activating',activation=activation))
    return w,p,cmd

def activate(data,v,target,store,ledger_key,public_key,reviewer_key,key,
             old,new,token,ttl,*,reviewed=False,_fault=None):
    w,p,cmd=begin_activation(data,v,target,store,ledger_key,public_key,reviewer_key,key,
                              old,new,token,ttl,reviewed=reviewed)
    # Do not retry a failed/ambiguous append. Exact pending commit can be
    # confirmed by a reviewed operator; no reset or fallback to old owner.
    if new.process.poll() is not None: raise LedgerError('successor stopped before activation')
    q=w.append(p,cmd,_fault=_fault)
    return w,q
