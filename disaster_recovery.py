"""F.2 OFFLINE reference vault: CAS-protected encrypted quiescent snapshots.
Not an external provider, live checkpoint writer, distributed lease or CLI.
Trusted store head/host and an independent pinned receipt are prerequisites.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile

from session_state import seal, restore, MAX_BYTES, NAMES
from state_store import session_lock, latest, digest
from cloud_continuity import MARKER, STARTED, COMPLETION

class VaultError(ValueError):
    pass

@dataclass(frozen=True)
class Receipt:
    revision: int
    sha256: str

    def __post_init__(self):
        if type(self.revision) is not int or not 1 <= self.revision < 2**63 or not re.fullmatch(r'[0-9a-f]{64}', self.sha256):
            raise VaultError('Invalid receipt')


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _key(key, scope):
    if not isinstance(key, bytes) or len(key) != 32:
        raise VaultError('Invalid vault key')
    return hmac.new(key, b'R00.4.1-F.2 vault\0' + scope.encode('ascii'), hashlib.sha256).digest()


class ReferenceVault:
    """SQLite fixture in separate trusted directory. Never creates on open.
    CAS compares exact receipt, not only sequence; no automatic retries/reset.
    A lost response after commit is ambiguous: read verified head and reconcile.
    """
    def __init__(self, path, scope, key):
        self.path = Path(path).absolute()
        if not isinstance(scope,str) or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',scope):
            raise VaultError('Invalid vault scope')
        self.scope=scope
        self.key=_key(key,scope)
        self._safe_file()

    def _safe_file(self):
        info=self.path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:
            raise VaultError('Unsafe vault file')

    @classmethod
    def create(cls,path,scope,key,root):
        """Explicit one-time initialization from verified quiescent state."""
        path=Path(path).absolute(); root=Path(root).resolve()
        if path.resolve().is_relative_to(root):
            raise VaultError('Vault must be outside the source workspace')
        if not isinstance(scope,str) or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',scope):
            raise VaultError('Invalid vault scope')
        derived=_key(key,scope)
        with session_lock(root/'.scanner-session.lock'):
            blob=seal(root,derived,scope+'/clean',1)
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600); os.close(fd)
            vault=cls(path,scope,key)
            # Failure leaves an unusable file; never silently recreate it.
            with vault._db() as db:
                db.execute('BEGIN IMMEDIATE')
                db.execute("CREATE TABLE head (id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT NOT NULL, revision INTEGER NOT NULL, sha TEXT NOT NULL, blob BLOB NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('clean','unsafe')))")
                db.execute('INSERT INTO head VALUES(1,?,?,?,?,?)',(scope,1,_sha(blob),blob,'clean'))
                db.commit()
        return vault,Receipt(1,_sha(blob))

    @contextmanager
    def _db(self):
        self._safe_file()
        db=sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,timeout=5,isolation_level=None)
        try:
            db.execute('PRAGMA synchronous=FULL')
            yield db
        finally:
            db.close()

    def _read(self,db):
        rows=db.execute('SELECT scope,revision,sha,blob,phase FROM head').fetchall()
        if len(rows)!=1:
            raise VaultError('Missing or ambiguous vault head')
        scope,rev,sha,blob,phase=rows[0]; receipt=Receipt(rev,sha)
        if scope!=self.scope or phase not in ('clean','unsafe') or not isinstance(blob,bytes) or len(blob)>MAX_BYTES+32 or _sha(blob)!=sha:
            raise VaultError('Vault head integrity mismatch')
        return receipt,blob,phase

    def _authenticate(self,receipt,blob,phase):
        with tempfile.TemporaryDirectory() as d:
            restore(Path(d),blob,self.key,self.scope+'/'+phase,receipt.revision)
            return {n:(g,digest(g,s)) for n in NAMES[::2] for g,s,_ in [latest(Path(d)/n)]}

    def status(self):
        with self._db() as db:
            receipt,blob,phase=self._read(db)
        self._authenticate(receipt,blob,phase)
        return receipt,phase

    def head(self):
        return self.status()[0]

    def commit(self,root,expected):
        if not isinstance(expected,Receipt): raise VaultError('Expected pinned receipt required')
        root=Path(root).resolve()
        if self.path.resolve().is_relative_to(root): raise VaultError('Vault inside source workspace')
        with session_lock(root/'.scanner-session.lock'):
            with self._db() as db:
                db.execute('BEGIN IMMEDIATE')
                old,old_blob,phase=self._read(db)
                if old!=expected: raise VaultError('CAS rejected stale writer')
                prior=self._authenticate(old,old_blob,phase)
                if phase!='clean': raise VaultError('Unresolved possible delivery; explicit reconciliation required')
                for n in NAMES[::2]:
                    gen,state,repair=latest(root/n); prev,sha=prior[n]
                    if repair or gen<prev or (gen==prev and digest(gen,state)!=sha):
                        raise VaultError('Local checkpoint rollback or divergence')
                new_rev=old.revision+1
                blob=seal(root,self.key,self.scope+'/clean',new_rev); new=Receipt(new_rev,_sha(blob))
                changed=db.execute('UPDATE head SET revision=?,sha=?,blob=? WHERE id=1 AND revision=? AND sha=?',(new_rev,new.sha256,blob,old.revision,old.sha256))
                if changed.rowcount!=1: raise VaultError('CAS update not confirmed')
                db.commit()
                return new

    def arm_uncertain(self,expected):
        """Reference pre-traffic fence: persist unresolved phase BEFORE exposure.
        No scanner integration in F.2; F.3 must prove lease and clean release.
        No automatic disarm or recovery from an unresolved delivery window.
        """
        if not isinstance(expected,Receipt): raise VaultError('Expected pinned receipt required')
        with self._db() as db:
            db.execute('BEGIN IMMEDIATE')
            old,blob,phase=self._read(db)
            if old!=expected: raise VaultError('CAS rejected stale writer')
            self._authenticate(old,blob,phase)
            if phase!='clean': raise VaultError('Already unresolved')
            with tempfile.TemporaryDirectory() as d:
                restore(Path(d),blob,self.key,self.scope+'/clean',old.revision)
                new_rev=old.revision+1
                updated=seal(Path(d),self.key,self.scope+'/unsafe',new_rev)
            new=Receipt(new_rev,_sha(updated))
            changed=db.execute('UPDATE head SET revision=?,sha=?,blob=?,phase=? WHERE id=1 AND revision=? AND sha=?',(new.revision,new.sha256,updated,'unsafe',old.revision,old.sha256))
            if changed.rowcount!=1: raise VaultError('CAS arm not confirmed')
            db.commit()
        return new

    def recover(self,root,expected):
        """Restore exact externally pinned latest head to empty workspace.
        Never interpret an older receipt as authority to recover an old blob.
        No scanner start or external message is authorized by this operation.
        """
        if not isinstance(expected,Receipt): raise VaultError('Expected pinned receipt required')
        root=Path(root).resolve()
        if self.path.resolve().is_relative_to(root): raise VaultError('Vault inside target workspace')
        with session_lock(root/'.scanner-session.lock'):
            if any((root/n).exists() or (root/n).is_symlink() for n in (MARKER,STARTED,COMPLETION,'state.enc')):
                raise VaultError('Existing session evidence; recovery target not clean')
            with self._db() as db:
                db.execute('BEGIN IMMEDIATE')
                actual,blob,phase=self._read(db)
                if actual!=expected: raise VaultError('Pinned receipt differs from current vault head')
                self._authenticate(actual,blob,phase)
                if phase!='clean': raise VaultError('Unresolved possible delivery; restore refused')
                restore(root,blob,self.key,self.scope+'/clean',actual.revision)
                db.commit()
        return actual
