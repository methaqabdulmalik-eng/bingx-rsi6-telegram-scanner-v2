"""F.7c.5.4.4a full backup before witness confirmation (isolated only).

Durable witness policy; per-pin authenticated manifest in the same
transaction as confirmation. Backup bytes written/read independently
first. Pending on failure; no clear, automatic retry or live authority.
"""
import hmac
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from delta_ledger import LedgerError,canonical,sha
from segmented_backup_fixture import backup_document_locked,_seal,verify_exact_bundle
from segmented_backup_store import BackupStore
from global_pin_witness_fixture import GlobalPinWitness,config_locked

def _pub(k): return k.public_bytes(Encoding.Raw,PublicFormat.Raw).hex()

class BackupBinding:
    def __init__(self,store,ledger_key,public_key,reviewer,key,*,synthetic_only=False,incremental=False):
        if (synthetic_only is not True or type(incremental) is not bool or type(store) is not BackupStore
                or type(ledger_key) is not bytes or len(ledger_key)!=32
                or type(key) is not bytes or len(key)!=32 or key==ledger_key
                or not isinstance(reviewer,Ed25519PrivateKey)):
            raise LedgerError('explicit separate automatic backup binding required')
        self.store=store; self.ledger_key=ledger_key; self.public_key=public_key
        self.reviewer=reviewer; self.key=key; self.incremental=incremental

    def tag(self,v):
        if self.store.v is not v: raise LedgerError('exact backup witness instance required')
        return v._tag(canonical(['F75 incremental backup v1' if self.incremental else 'F75 automatic backup v1',sha(self.ledger_key),
                     _pub(self.public_key),_pub(self.reviewer.public_key()),sha(self.key)]))

    def verify(self,data,v,p,config):
        return verify_exact_bundle(data,v,p,config,self.ledger_key,self.public_key,
                                   self.reviewer.public_key(),self.key)

    def save_locked(self,w,primary,v,p,config,*,witness_cur=None,predecessor=None):
        if (_pub(w.reviewer_key)!=_pub(self.reviewer.public_key())
                or self.store.connect is w.connect):
            raise LedgerError('automatic backup key or connection mismatch')
        doc=backup_document_locked(w,primary,p,v,config)
        if self.incremental:
            from incremental_backup_fixture import save_incremental
            return save_incremental(self,v,witness_cur,p,config,doc,predecessor)
        # Existing exact bytes may have survived a lost reply. Never replace.
        with self.store._tx() as cur:
            cur.execute('SELECT pin FROM f75_backup.bundle WHERE scope=%s AND revision=%s',
                        (v.scope,p.revision))
            row=cur.fetchone()
            if row is None:
                data=_seal(v.scope,p,doc,self.reviewer,self.key)
                self.verify(data,v,p,config)
                cur.execute('INSERT INTO f75_backup.bundle(scope,revision,pin,digest,blob) VALUES(%s,%s,%s,%s,%s) ON CONFLICT(scope,revision) DO NOTHING',
                            (v.scope,p.revision,p.digest,sha(data),data))
            else:
                if row[0]!=p.digest: raise LedgerError('backup revision conflict')
                data=self.store._read(cur,p)
            if self.store._read(cur,p)!=data:
                raise LedgerError('automatic backup bytes conflict')
        # Separate committed readback; compare replay against primary doc.
        with self.store._tx() as cur:
            persisted=self.store._read(cur,p)
        result=self.verify(persisted,v,p,config)
        if persisted!=data or result['state_tag']!=doc['state_tag']:
            raise LedgerError('automatic backup state mismatch')
        return sha(persisted),len(persisted)

def required_locked(v,cur):
    cur.execute('SELECT binding FROM f75_witness.backup_required WHERE scope=%s',(v.scope,))
    row=cur.fetchone()
    b=getattr(v,'_backup_binding',None)
    if row is None:
        if b is not None: raise LedgerError('automatic backup policy missing')
        return None
    if type(b) is not BackupBinding or not hmac.compare_digest(row[0],b.tag(v)):
        raise LedgerError('automatic backup binding required')
    return b

def _manifest_tag(v,p,digest,size):
    return v._tag(canonical(['F75 backup manifest v1',v.scope,p.revision,p.digest,digest,size]))

def manifest_locked(v,cur,p):
    cur.execute('SELECT pin,digest,size,tag FROM f75_witness.backup_manifest WHERE scope=%s AND revision=%s',
                (v.scope,p.revision))
    row=cur.fetchone()
    if row is None or row[0]!=p.digest or not hmac.compare_digest(row[3],_manifest_tag(v,p,row[1],row[2])):
        raise LedgerError('exact authenticated backup manifest required')
    return row[1],row[2]

def record_locked(v,cur,p,digest,size):
    cur.execute('INSERT INTO f75_witness.backup_manifest(scope,revision,pin,digest,size,tag) VALUES(%s,%s,%s,%s,%s,%s)',
                (v.scope,p.revision,p.digest,digest,size,_manifest_tag(v,p,digest,size)))

def enroll_backup(w,p,v,b,*,reviewed=False):
    if reviewed is not True or type(v) is not GlobalPinWitness or type(b) is not BackupBinding:
        raise LedgerError('explicit automatic backup enrollment required')
    v._binding(w)
    if v.verify_current(w,reviewed=True)['pin']!=p: raise LedgerError('exact current pin required')
    with w._tx() as primary:
        w._replay(primary,p)
        config=config_locked(w,primary)
        from database_fence_fixture import db_identity,guard_locked
        writer=db_identity(primary)
        with v._tx() as cur:
            current,pending,c,_=v._read(cur)
            if (current,pending,c)!=(p,None,config) or required_locked(v,cur) is not None:
                raise LedgerError('fresh automatic backup policy required')
            guard_locked(v,cur,writer)
            digest,size=(b.save_locked(w,primary,v,p,config,witness_cur=cur) if b.incremental else b.save_locked(w,primary,v,p,config))
            cur.execute('INSERT INTO f75_witness.backup_required(scope,binding) VALUES(%s,%s)',
                        (v.scope,b.tag(v)))
            record_locked(v,cur,p,digest,size)
    v._backup_binding=b

def bind_backup(v,b,*,reviewed=False):
    if reviewed is not True or type(v) is not GlobalPinWitness or type(b) is not BackupBinding:
        raise LedgerError('explicit automatic backup rebind required')
    with v._tx() as cur:
        p,_,config,_=v._read(cur)
        cur.execute('SELECT binding FROM f75_witness.backup_required WHERE scope=%s',(v.scope,))
        row=cur.fetchone()
        if row is None or not hmac.compare_digest(row[0],b.tag(v)):
            raise LedgerError('automatic backup binding mismatch')
        if b.incremental:
            from incremental_backup_fixture import read_chain
            read_chain(b,v,cur,p,config)
        else:
            digest,size=manifest_locked(v,cur,p)
            with b.store._tx() as bc: data=b.store._read(bc,p)
            if (sha(data),len(data))!=(digest,size):
                raise LedgerError('automatic backup manifest mismatch')
            b.verify(data,v,p,config)
    v._backup_binding=b

def prepare_guard(v,cur,p):
    b=required_locked(v,cur)
    if b is not None:
        if b.incremental:
            from incremental_backup_fixture import read_chain
            _,_,config,_=v._read(cur)
            read_chain(b,v,cur,p,config)
        else:
            digest,size=manifest_locked(v,cur,p)
            with b.store._tx() as bc: data=b.store._read(bc,p)
            if (sha(data),len(data))!=(digest,size):
                raise LedgerError('automatic backup manifest mismatch')

def confirm_guard(w,primary,v,cur,old,new,config):
    b=required_locked(v,cur)
    if b is not None:
        manifest_locked(v,cur,old)
        digest,size=(b.save_locked(w,primary,v,new,config,witness_cur=cur,predecessor=old) if b.incremental else b.save_locked(w,primary,v,new,config))
        record_locked(v,cur,new,digest,size)

def manifest_view(v):
    with v._tx() as cur:
        p,pending,_,_=v._read(cur)
        if pending is not None: raise LedgerError('pending witness blocks backup recovery')
        digest,size=manifest_locked(v,cur,p)
        return dict(revision=p.revision,digest=p.digest,backup_sha=digest,backup_bytes=size,
                    authorized_to_send=False)
