"""F.7-FINAL: isolated database-loss backup and reviewed evidence restoration.
No production provider, automatic takeover, pruning, or live transport.
Precommit archive is NOT proof of commit: only independent confirmed pin selects
a recovery candidate. A pending witness always blocks ordinary restoration.
"""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from delta_ledger import LedgerError,Pin,canonical,sha,MAX_EVENTS
from postgres_checkpoint import SnapshotPin
from incremental_checkpoint_fixture import IncrementalFixtureLedger,IncrementalCheckpoint
from independent_pin_witness import IndependentPinWitness
from session_state import NAMES
from state_store import session_lock

MAGIC=b'F7B1'
MAX_ARCHIVE=32*1024*1024
MAX_DIRECTORY=128*1024*1024
# Fixed schemas and column names, never accept SQL names from an archive.
TABLES=(
    ('head',('revision','digest','genesis_tag'),None,'revision'),
    ('event',('revision','previous','digest','blob'),3,'revision'),
    ('snapshot',('revision','ledger_digest','snapshot_digest','blob'),3,'revision'),
    ('operation_binding',('op','blob'),1,'op'),
    ('snapshot_chunk',('chunk_id','blob'),1,'chunk_id'),
)

def _pin(pin):
    if not isinstance(pin,SnapshotPin): raise LedgerError('exact backup pin required')
    return [pin.ledger.revision,pin.ledger.digest,pin.digest]

def _inventory(v,cur,pin):
    """Authenticate entire scope, including history not used by current replay."""
    state,_=v._replay(cur,pin.ledger)
    actual,_=v.checkpoint._latest(cur)
    if actual!=pin: raise LedgerError('backup pin mismatch')
    cur.execute('SELECT revision,digest FROM f63_candidate.event WHERE scope=%s ORDER BY revision',(v.scope,))
    chain={0:'0'*64,**dict(cur.fetchall())}
    cur.execute('SELECT revision,ledger_digest,snapshot_digest,blob FROM f63_candidate.snapshot WHERE scope=%s ORDER BY revision',(v.scope,))
    rows=cur.fetchall()
    if len(rows)!=pin.ledger.revision+1: raise LedgerError('backup manifest count mismatch')
    refs=set()
    for i,(rev,ld,sd,data) in enumerate(rows):
        if rev!=i or chain.get(rev)!=ld: raise LedgerError('backup historical lineage mismatch')
        p=SnapshotPin(Pin(rev,ld),sd)
        _,ids=v.checkpoint._manifest(p,data); refs.update(ids)
        blob=v.checkpoint._materialize(cur,p,data)
        v.checkpoint._decode_anchors(p,blob)
    cur.execute('SELECT chunk_id FROM f63_candidate.snapshot_chunk WHERE scope=%s',(v.scope,))
    if {row[0] for row in cur}!=refs: raise LedgerError('backup orphan or missing chunk')
    return state

class FixtureArchive:
    """Trusted directory outside workspace and database, separate 256-bit key.
    Immutable per-pin files; bounded full logical export, not an efficient
    production backup service. Equality/size of revision files is visible.
    """
    def __init__(self,directory,scope,key,*,synthetic_only=False):
        if (synthetic_only is not True or not isinstance(scope,str)
                or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',scope)
                or not isinstance(key,bytes) or len(key)!=32):
            raise LedgerError('explicit synthetic backup binding required')
        self.directory=Path(directory).absolute()
        self.scope=scope
        self.key=hmac.new(key,b'F7 database backup\0'+scope.encode('ascii'),hashlib.sha256).digest()
        self._safe_dir()
    def _safe_dir(self):
        st=self.directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_mode&0o077:
            raise LedgerError('private backup directory required')
    def path(self,pin):
        r,ld,sd=_pin(pin)
        return self.directory/(str(r)+'-'+ld+'-'+sd+'.enc')
    def _aad(self,pin):
        return canonical(['F7 database backup',self.scope,_pin(pin)])
    def _read(self,pin):
        self._safe_dir()
        path=self.path(pin)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_mode&0o077 or not 32<=st.st_size<=MAX_ARCHIVE:
                raise LedgerError('invalid backup file bounds or permissions')
            with os.fdopen(fd,'rb',closefd=False) as f: blob=f.read(MAX_ARCHIVE+1)
        finally: os.close(fd)
        if len(blob)!=st.st_size or not blob.startswith(MAGIC): raise LedgerError('invalid backup envelope')
        try:
            raw=AESGCM(self.key).decrypt(blob[4:16],blob[16:],self._aad(pin))
            b=json.loads(raw)
            if (canonical(b)!=raw or set(b)!={'version','scope','pin','tables'}
                    or type(b['version']) is not int or b['version']!=1
                    or b['scope']!=self.scope or b['pin']!=_pin(pin)
                    or not isinstance(b['tables'],dict) or set(b['tables'])!={t[0] for t in TABLES}):
                raise LedgerError('backup binding mismatch')
            for table,cols,idx,_ in TABLES:
                rows=b['tables'][table]
                if not isinstance(rows,list) or any(not isinstance(r,list) or len(r)!=len(cols) for r in rows):
                    raise LedgerError('invalid backup row format')
                if idx is not None:
                    for r in rows:
                        if not isinstance(r[idx],str): raise LedgerError('invalid backup ciphertext')
                        value=base64.b64decode(r[idx],validate=True)
                        if base64.b64encode(value).decode('ascii')!=r[idx]: raise LedgerError('noncanonical ciphertext')
            return b
        except Exception as exc: raise LedgerError('backup authentication failed') from exc
    def _write(self,pin,body):
        self._safe_dir()
        raw=canonical(body)
        if len(raw)+32>MAX_ARCHIVE: raise LedgerError('backup payload capacity exhausted')
        path=self.path(pin)
        if path.exists() or path.is_symlink():
            if canonical(self._read(pin))!=raw: raise LedgerError('immutable backup conflict')
            return
        total=0
        for p in self.directory.iterdir():
            s=p.lstat()
            if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_mode&0o077 or not re.fullmatch(r'[0-9]+-[0-9a-f]{64}-[0-9a-f]{64}\.enc',p.name):
                raise LedgerError('unexpected backup directory entry')
            total+=s.st_size
        if total+len(raw)+32>MAX_DIRECTORY: raise LedgerError('backup directory capacity exhausted; no eviction')
        nonce=secrets.token_bytes(12)
        blob=MAGIC+nonce+AESGCM(self.key).encrypt(nonce,raw,self._aad(pin))
        fd,name=tempfile.mkstemp(prefix='.pending-',dir=self.directory)
        try:
            with os.fdopen(fd,'wb') as f:
                f.write(blob); f.flush(); os.fsync(f.fileno())
            os.link(name,path,follow_symlinks=False)
            os.unlink(name)
            dirfd=os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY)
            try: os.fsync(dirfd)
            finally: os.close(dirfd)
        finally:
            if os.path.exists(name): os.unlink(name)
        if canonical(self._read(pin))!=raw: raise LedgerError('backup write verification failed')
    def capture(self,v,cur,pin):
        if not isinstance(v,BackupFixtureLedger) or v.scope!=self.scope or v.archive is not self:
            raise LedgerError('exact backup ledger required')
        _inventory(v,cur,pin)
        tables={}; estimate=0
        for table,cols,idx,order in TABLES:
            if idx is not None:
                cur.execute('SELECT COALESCE(sum(octet_length(blob)),0) FROM f63_candidate.'+table+' WHERE scope=%s',(self.scope,))
                estimate+=cur.fetchone()[0]
                if estimate*4//3>MAX_ARCHIVE: raise LedgerError('backup input capacity exhausted')
            cur.execute('SELECT '+','.join(cols)+' FROM f63_candidate.'+table+' WHERE scope=%s ORDER BY '+order,(self.scope,))
            rows=[]
            for row in cur:
                r=list(row)
                if idx is not None: r[idx]=base64.b64encode(bytes(r[idx])).decode('ascii')
                rows.append(r)
            tables[table]=rows
        self._write(pin,dict(version=1,scope=self.scope,pin=_pin(pin),tables=tables))

class BackupFixtureLedger(IncrementalFixtureLedger):
    def __init__(self,connect,scope,key,supervisor_key,rejection_key,archive,*,recovery_only=False,synthetic_only=False):
        if not isinstance(archive,FixtureArchive) or archive.scope!=scope or type(recovery_only) is not bool:
            raise LedgerError('exact isolated archive binding required')
        super().__init__(connect,scope,key,supervisor_key,rejection_key,synthetic_only=synthetic_only)
        self.archive=archive
        self.recovery_only=recovery_only
        self.key=hmac.new(self.key,b'F7-FINAL witnessed database archive',hashlib.sha256).digest()
        self.checkpoint=IncrementalCheckpoint(self,synthetic_only=True)
        self.binding_key=hmac.new(self.key,b'operation binding',hashlib.sha256).digest()
    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F7-FINAL database backup genesis',self.scope]),hashlib.sha256).hexdigest()
    def _aad(self,rev,previous):
        return canonical(['F7-FINAL database backup ledger',self.scope,rev,previous])
    def _outside(self,root):
        if self.archive.directory.resolve().is_relative_to(Path(root).resolve()):
            raise LedgerError('archive must survive workspace loss')
    def bootstrap_checkpoint(self,root,admin_connect,*,reviewed=False):
        if self.recovery_only: raise LedgerError('restored evidence is not an active runtime')
        self._outside(root)
        pin=super().bootstrap_checkpoint(root,admin_connect,reviewed=reviewed)
        # Genesis must be independently archived before claim. A failure here
        # leaves an unclaimed genesis; never overwrite/reset it.
        with self._tx() as cur: self.archive.capture(self,cur,pin)
        return pin
    def append_checkpoint(self,root,expected,command,*,_fault=None,_prepare=None):
        if self.recovery_only: raise LedgerError('restored evidence is not an active runtime')
        if _prepare is None: raise LedgerError('independent witness required for archived commit')
        self._outside(root)
        self.archive._read(expected)
        return super().append_checkpoint(root,expected,command,_fault=_fault,_prepare=_prepare)
    def _prepare_checkpoint(self,cur,old,new,prepare):
        if prepare is None: raise LedgerError('independent witness required')
        self.archive.capture(self,cur,new)
        # A precommit archive alone does not authorize restore or send.
        prepare(old,new)

def restore_database(target,admin_connect,witness,expected,*,reviewed=False):
    """Restore exact confirmed pin into a fresh empty isolated database.
    Never overwrite existing scope, never change owner, never permit sending.
    The caller must fence the original provider before any separate promotion.
    """
    if (reviewed is not True or not isinstance(target,BackupFixtureLedger)
            or not target.recovery_only or not isinstance(witness,IndependentPinWitness)
            or witness.scope!=target.scope or not callable(admin_connect)
            or not isinstance(expected,SnapshotPin)):
        raise LedgerError('explicit reviewed evidence restoration required')
    if witness.path.resolve().is_relative_to(target.archive.directory.resolve()):
        raise LedgerError('witness must be separate from archive')
    if witness.current()!=expected: raise LedgerError('stale or unconfirmed backup pin')
    body=target.archive._read(expected)
    with target._tx(admin_connect) as cur:
        # Fresh dedicated database only, including unrelated scopes.
        cur.execute('LOCK TABLE '+','.join('f63_candidate.'+t[0] for t in TABLES)+' IN ACCESS EXCLUSIVE MODE')
        for table,cols,idx,_ in TABLES:
            cur.execute('SELECT EXISTS(SELECT 1 FROM f63_candidate.'+table+')')
            if cur.fetchone()[0]: raise LedgerError('restore target not empty')
        for table,cols,idx,_ in TABLES:
            sql='INSERT INTO f63_candidate.'+table+'(scope,'+','.join(cols)+') VALUES('+','.join(['%s']*(len(cols)+1))+')'
            for row in body['tables'][table]:
                r=list(row)
                if idx is not None: r[idx]=base64.b64decode(r[idx],validate=True)
                cur.execute(sql,[target.scope,*r])
                if cur.rowcount!=1: raise LedgerError('restore insert failed')
        state=_inventory(target,cur,expected)
        if witness.current()!=expected: raise LedgerError('witness changed during restore')
    if witness.current()!=expected: raise LedgerError('witness changed after restore; keep target isolated')
    return dict(revision=expected.ledger.revision,operations=state['operations'],
                owner_present=state['owner'] is not None,authorized_to_send=False)
