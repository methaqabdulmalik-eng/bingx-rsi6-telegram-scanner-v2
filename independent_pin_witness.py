"""F.6.4c.1 synthetic independent pin witness.
Separate trusted directory and key; SQLite fixture only. No live provider.
A prepared but unresolved transaction blocks recovery. Never discard pending
evidence or fall back to an old pin automatically.
"""
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
from delta_ledger import Pin, LedgerError, canonical
from postgres_checkpoint import SnapshotPin
from owned_checkpoint_ledger import OwnedCheckpointLedger

def _encode(pin):
    if not isinstance(pin,SnapshotPin): raise LedgerError('exact snapshot pin required')
    return [pin.ledger.revision,pin.ledger.digest,pin.digest]

def _decode(row):
    if not isinstance(row,list) or len(row)!=3: raise LedgerError('invalid witness pin')
    return SnapshotPin(Pin(row[0],row[1]),row[2])

class IndependentPinWitness:
    def __init__(self,path,scope,key,*,synthetic_only=False):
        if (synthetic_only is not True or not isinstance(scope,str)
                or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',scope)
                or not isinstance(key,bytes) or len(key)!=32):
            raise LedgerError('explicit synthetic witness binding required')
        self.path=Path(path).absolute()
        self.scope=scope
        self.key=hmac.new(key,b'F.6.4c.1 independent witness\0'+scope.encode('ascii'),hashlib.sha256).digest()
        self._safe()

    def _safe(self):
        s=self.path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_mode&0o077:
            raise LedgerError('unsafe witness file')

    @contextmanager
    def _tx(self):
        self._safe()
        db=sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=5)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        finally: db.close()

    def _tag(self,raw):
        return hmac.new(self.key,raw,hashlib.sha256).hexdigest()

    @classmethod
    def create(cls,path,scope,key,initial,*,reviewed=False,synthetic_only=False):
        if reviewed is not True or synthetic_only is not True or not isinstance(initial,SnapshotPin) or initial.ledger.revision!=0:
            raise LedgerError('explicit reviewed genesis only')
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600); os.close(fd)
        obj=cls(path,scope,key,synthetic_only=True)
        raw=canonical({'scope':scope,'current':_encode(initial),'pending':None})
        with obj._tx() as db:
            db.execute('CREATE TABLE witness (id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL, tag TEXT NOT NULL)')
            db.execute('INSERT INTO witness VALUES(1,?,?)',(raw,obj._tag(raw)))
        return obj

    def _read(self,db):
        rows=db.execute('SELECT body,tag FROM witness').fetchall()
        if len(rows)!=1: raise LedgerError('missing or ambiguous witness')
        raw,tag=rows[0]
        if not isinstance(raw,bytes) or len(raw)>4096 or not isinstance(tag,str) or not hmac.compare_digest(self._tag(raw),tag):
            raise LedgerError('witness authentication failed')
        try:
            state=json.loads(raw)
            if canonical(state)!=raw or set(state)!={'scope','current','pending'} or state['scope']!=self.scope:
                raise LedgerError('invalid witness state')
            current=_decode(state['current'])
            pending=None if state['pending'] is None else _decode(state['pending'])
            if pending is not None and pending.ledger.revision!=current.ledger.revision+1:
                raise LedgerError('invalid pending revision')
        except Exception as exc: raise LedgerError('invalid witness encoding') from exc
        return current,pending,tag

    def _write(self,db,current,pending,tag):
        raw=canonical({'scope':self.scope,'current':_encode(current),
                       'pending':None if pending is None else _encode(pending)})
        cur=db.execute('UPDATE witness SET body=?,tag=? WHERE id=1 AND tag=?',(raw,self._tag(raw),tag))
        if cur.rowcount!=1: raise LedgerError('witness CAS failed')

    def evidence(self):
        with self._tx() as db:
            current,pending,_=self._read(db)
            return current,pending

    def current(self):
        current,pending=self.evidence()
        if pending is not None: raise LedgerError('unresolved witness; explicit review required')
        return current

    def prepare(self,old,new):
        if not isinstance(old,SnapshotPin) or not isinstance(new,SnapshotPin) or new.ledger.revision!=old.ledger.revision+1:
            raise LedgerError('nonconsecutive witness revision')
        with self._tx() as db:
            current,pending,tag=self._read(db)
            if current!=old or pending is not None: raise LedgerError('stale or unresolved witness')
            self._write(db,current,new,tag)

    def confirm_committed(self,new,*,verified=False):
        # Trusted coordinator only. This declaration is not provider attestation.
        if verified is not True or not isinstance(new,SnapshotPin): raise LedgerError('verified commit required')
        with self._tx() as db:
            current,pending,tag=self._read(db)
            if pending!=new: raise LedgerError('pending witness mismatch')
            self._write(db,new,None,tag)

class WitnessedRecovery:
    def __init__(self,ledger,witness,*,synthetic_only=False):
        if (synthetic_only is not True or not isinstance(ledger,OwnedCheckpointLedger)
                or not isinstance(witness,IndependentPinWitness) or witness.scope!=ledger.scope):
            raise LedgerError('explicit matching synthetic stores required')
        self.ledger=ledger
        self.witness=witness

    def _outside(self,root):
        root=Path(root).resolve()
        if self.witness.path.resolve().is_relative_to(root):
            raise LedgerError('witness must be outside disposable workspace')

    def append(self,root,command,*,_fault=None):
        self._outside(root)
        old=self.witness.current()
        def fault(stage,pin):
            if _fault is not None: _fault(stage,pin)
            if stage=='after_commit':
                self.witness.confirm_committed(pin,verified=True)
        result=self.ledger.append_checkpoint(root,old,command,_prepare=self.witness.prepare,_fault=fault)
        if self.witness.current()!=result: raise LedgerError('witness result mismatch')
        return result

    def recover(self,root,*,reviewed=False):
        self._outside(root)
        pin=self.witness.current()
        evidence=self.ledger.recover_evidence(root,pin,reviewed=reviewed)
        if self.witness.current()!=pin: raise LedgerError('witness changed during recovery')
        return evidence

    def reconcile_committed(self,*,reviewed=False):
        """Only confirm exact prepared newer state after authenticated recovery.
        If DB did not commit, remains blocked; no automatic rollback/reset.
        """
        if reviewed is not True: raise LedgerError('explicit review required')
        _,pending=self.witness.evidence()
        if pending is None: raise LedgerError('no pending witness')
        with tempfile.TemporaryDirectory() as d:
            self.ledger.recover_evidence(Path(d),pending,reviewed=True)
        self.witness.confirm_committed(pending,verified=True)
        return pending
