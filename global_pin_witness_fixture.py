"""F.7c.5.1 provider-neutral PostgreSQL global-pin witness fixture.

Separate connection/role/key, exact authenticated primary audit and
configuration binding. No external provider, independent physical
durability, automatic write integration or rollback of pending evidence.
"""
from contextlib import contextmanager
import hashlib
import hmac
import json
from delta_ledger import LedgerError,canonical,sha,hex64
from segmented_fixture_ledger import GlobalPin,SegmentedFixtureLedger
from rotating_segment_ledger import RotatingSegmentLedger
from segment_history_fixture import audit_history
from completion_capacity_fixture import _enabled
from lease_boundary_fixture import policy

def _pin(p):
    if type(p) is not GlobalPin: raise LedgerError('exact global pin required')
    return [p.revision,p.digest]

def _decode(p):
    if type(p) is not list or len(p)!=2: raise LedgerError('invalid witness pin')
    return GlobalPin(*p)

def verified_config(w,p):
    if type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger):
        raise LedgerError('exact synthetic segment required')
    audit_history(w,p,reviewed=True)
    with w._tx() as cur:
        w._replay(cur,p)
        return config_locked(w,cur)

def config_locked(w,cur):
    return sha(canonical(dict(scope=w.scope,base=[w._base.revision,w._base.digest],
                   base_checkpoint=sha(w._blob),base_signature=w._signature,
                   guard=_enabled(cur,w.scope),lease_policy=policy(cur,w.scope))))

class GlobalPinWitness:
    def __init__(self,connect,scope,key,*,synthetic_only=False):
        if (synthetic_only is not True or not callable(connect)
                or type(scope) is not str or not scope.startswith('fixture/')
                or not 8<=len(scope)<=128 or type(key) is not bytes or len(key)!=32):
            raise LedgerError('explicit synthetic witness binding required')
        self.connect=connect; self.scope=scope
        self.key=hmac.new(key,b'F.7c.5.1 global witness\0'+scope.encode(),hashlib.sha256).digest()

    @contextmanager
    def _tx(self):
        db=self.connect()
        try:
            db.set_session(isolation_level='READ COMMITTED',readonly=False,autocommit=False)
            with db:
                with db.cursor() as cur:
                    cur.execute("SET LOCAL synchronous_commit = on")
                    cur.execute("SET LOCAL lock_timeout = '3s'")
                    cur.execute("SET LOCAL statement_timeout = '10s'")
                    yield cur
        finally: db.close()

    def _raw(self,current,pending,config):
        return canonical(dict(scope=self.scope,current=_pin(current),
                  pending=None if pending is None else _pin(pending),config=config))

    def _tag(self,raw):
        return hmac.new(self.key,raw,hashlib.sha256).hexdigest()

    def _read(self,cur):
        cur.execute('SELECT body,tag FROM f75_witness.pin WHERE scope=%s FOR UPDATE',(self.scope,))
        row=cur.fetchone()
        if row is None: raise LedgerError('missing witness')
        raw=bytes(row[0]); tag=row[1]
        if len(raw)>4096 or not hmac.compare_digest(self._tag(raw),tag):
            raise LedgerError('witness authentication failed')
        try:
            obj=json.loads(raw)
            if (canonical(obj)!=raw or set(obj)!={'scope','current','pending','config'}
                    or obj['scope']!=self.scope or not hex64(obj['config'])):
                raise LedgerError('invalid witness encoding')
            current=_decode(obj['current'])
            pending=None if obj['pending'] is None else _decode(obj['pending'])
            if pending is not None and pending.revision!=current.revision+1:
                raise LedgerError('invalid pending witness revision')
            return current,pending,obj['config'],tag
        except Exception as exc: raise LedgerError('invalid witness encoding') from exc

    def _write(self,cur,current,pending,config,tag):
        raw=self._raw(current,pending,config)
        cur.execute('UPDATE f75_witness.pin SET body=%s,tag=%s WHERE scope=%s AND tag=%s',
                    (raw,self._tag(raw),self.scope,tag))
        if cur.rowcount!=1: raise LedgerError('witness CAS failed')

    def _binding(self,w):
        if (type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger)
                or w.scope!=self.scope or w.connect is self.connect):
            raise LedgerError('separate matching witness connection required')

    def initialize(self,w,p,*,reviewed=False):
        if reviewed is not True: raise LedgerError('explicit witness bootstrap review required')
        self._binding(w)
        config=verified_config(w,p)
        raw=self._raw(p,None,config)
        with self._tx() as cur:
            cur.execute('INSERT INTO f75_witness.pin(scope,body,tag) VALUES(%s,%s,%s)',
                        (self.scope,raw,self._tag(raw)))
        return p

    def evidence(self):
        with self._tx() as cur: return self._read(cur)[:3]

    def current(self):
        current,pending,_=self.evidence()
        if pending is not None: raise LedgerError('pending witness blocks recovery')
        return current

    def prepare(self,old,new,*,reviewed=False,writer=None,command_sha=None):
        if (reviewed is not True or type(old) is not GlobalPin
                or type(new) is not GlobalPin or new.revision!=old.revision+1):
            raise LedgerError('reviewed consecutive global pins required')
        with self._tx() as cur:
            current,pending,config,tag=self._read(cur)
            if current!=old or pending is not None:
                raise LedgerError('stale or pending witness')
            from database_fence_fixture import guard_locked
            guard_locked(self,cur,writer,command_sha=command_sha)
            from automatic_backup_fixture import prepare_guard
            prepare_guard(self,cur,current)
            self._write(cur,current,new,config,tag)

    def confirm(self,w,new,*,reviewed=False):
        if reviewed is not True: raise LedgerError('explicit commit verification required')
        self._binding(w)
        current,pending,config=self.evidence()
        if pending!=new: raise LedgerError('exact pending pin required')
        if verified_config(w,new)!=config: raise LedgerError('witness configuration mismatch')
        from database_fence_fixture import db_identity,guard_locked,replace_locked
        with w._tx() as primary:
            state,_=w._replay(primary,new)
            if config_locked(w,primary)!=config:
                raise LedgerError('witness configuration changed before confirmation')
            writer=db_identity(primary)
            with self._tx() as cur:
                a,b,c,tag=self._read(cur)
                if (a,b,c)!=(current,pending,config): raise LedgerError('witness changed')
                fence=guard_locked(self,cur,writer,confirmed_state=state)
                if fence is not None and fence['status']=='activating':
                    if fence['pin']!=[current.revision,current.digest]:
                        raise LedgerError('activation predecessor changed')
                    from database_activation_fixture import verify_activation_event
                    verify_activation_event(w,primary,current,new,fence)
                    replace_locked(self,cur,fence,dict(fence,epoch=4,status='activated'))
                from automatic_backup_fixture import confirm_guard
                confirm_guard(w,primary,self,cur,current,new,config)
                self._write(cur,new,None,config,tag)
        return new

    def verify_current(self,w,*,reviewed=False):
        if reviewed is not True: raise LedgerError('explicit recovery review required')
        self._binding(w)
        current,pending,config=self.evidence()
        if pending is not None: raise LedgerError('pending witness blocks recovery')
        if verified_config(w,current)!=config: raise LedgerError('witness configuration mismatch')
        if self.evidence()!=(current,pending,config): raise LedgerError('witness changed')
        return dict(pin=current,authorized_to_send=False)
