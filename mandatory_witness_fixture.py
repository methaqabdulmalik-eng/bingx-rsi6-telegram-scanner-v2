"""F.7c.5.2 opt-in mandatory application-level witness binding.

Durable primary marker requires a matching witness for every append and
rotation. Trusted adapter only: old binaries/direct SQL/admin can bypass
this application guard. No external service or real transport.
"""
import hmac
from delta_ledger import LedgerError,canonical,sha
from global_pin_witness_fixture import GlobalPinWitness,config_locked
from segmented_fixture_ledger import GlobalPin,SegmentedFixtureLedger
from rotating_segment_ledger import RotatingSegmentLedger

def marker(cur,scope):
    cur.execute('SELECT binding FROM f73_fixture.witness_required WHERE scope=%s',(scope,))
    r=cur.fetchone()
    return None if r is None else r[0]

def identity(v):
    return v._tag(b'F.7c.5.2 mandatory witness identity')

def _check(w,v):
    if type(v) is not GlobalPinWitness: raise LedgerError('exact witness required')
    v._binding(w)

def enroll(w,p,v,admin_connect,*,reopen=None,reviewed=False):
    if reviewed is not True or not callable(admin_connect):
        raise LedgerError('explicit witness enrollment required')
    _check(w,v)
    v.verify_current(w,reviewed=True)
    with w._tx(admin_connect) as cur:
        w._replay(cur,p)
        if v.evidence()!=(p,None,config_locked(w,cur)):
            raise LedgerError('witness enrollment state changed')
        from completion_capacity_fixture import _enabled
        if not _enabled(cur,w.scope): raise LedgerError('completion guard required')
        cur.execute('INSERT INTO f73_fixture.witness_required(scope,binding) VALUES(%s,%s)',
                    (w.scope,identity(v)))
    bind(w,p,v,reopen=reopen,reviewed=True)

def bind(w,p,v,*,reopen=None,reviewed=False):
    if reviewed is not True or (reopen is not None and not callable(reopen)):
        raise LedgerError('explicit witness binding required')
    _check(w,v)
    if v.verify_current(w,reviewed=True)['pin']!=p:
        raise LedgerError('exact current witness pin required')
    with w._tx() as cur:
        w._replay(cur,p)
        if marker(cur,w.scope)!=identity(v) or v.evidence()!=(p,None,config_locked(w,cur)):
            raise LedgerError('witness binding mismatch')
    w._mandatory_witness=v
    w._witness_reopen=reopen

def require_locked(w,cur,p,command=None):
    required=marker(cur,w.scope)
    v=getattr(w,'_mandatory_witness',None)
    if required is None:
        if v is not None: raise LedgerError('mandatory witness marker missing')
        return None
    _check(w,v)
    if not hmac.compare_digest(required,identity(v)):
        raise LedgerError('mandatory witness identity mismatch')
    if v.evidence()!=(p,None,config_locked(w,cur)):
        raise LedgerError('mandatory witness pending, stale or configuration mismatch')
    from database_fence_fixture import check_writer,db_identity
    check_writer(v,db_identity(cur),None if command is None else sha(canonical(command)))
    return v

def prepare_locked(w,cur,v,old,new,command=None):
    if v is not None:
        if v.evidence()!=(old,None,config_locked(w,cur)):
            raise LedgerError('mandatory witness changed before prepare')
        from database_fence_fixture import db_identity
        v.prepare(old,new,reviewed=True,writer=db_identity(cur),
                  command_sha=None if command is None else sha(canonical(command)))

def confirm_rotation(w,v,p):
    if v is None: return
    reopen=getattr(w,'_witness_reopen',None)
    if not callable(reopen): raise LedgerError('exact witness rotation reopen required')
    z=reopen(p)
    if (type(z) is not RotatingSegmentLedger or z.scope!=w.scope
            or z._base!=w._base or z.key!=w.key or z._rotation!=p or z._anchor!=p.digest):
        raise LedgerError('exact rotated witness writer required')
    v.confirm(z,p,reviewed=True)
    bind(z,p,v,reopen=reopen,reviewed=True)

def carry_binding(old,new,p):
    v=getattr(old,'_mandatory_witness',None)
    if v is not None:
        bind(new,p,v,reopen=old._witness_reopen,reviewed=True)

def freeze_config(cur,scope):
    if marker(cur,scope) is not None:
        raise LedgerError('witness-bound configuration is frozen')
