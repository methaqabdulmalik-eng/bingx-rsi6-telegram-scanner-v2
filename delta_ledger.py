"""F.6.3a isolated append-only reference. NOT a production transport or provider.
Full authenticated replay on each append is deliberate. Independent pins and
trusted clocks are supplied by caller; no automatic reset or owner takeover.
"""
from dataclasses import dataclass
from pathlib import Path
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
from contextlib import contextmanager
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_EVENTS = 16384
MAX_EVENT_BYTES = 65536
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_TTL_MS = 3600000
ZERO = '0' * 64

class LedgerError(ValueError): pass

@dataclass(frozen=True)
class Pin:
    revision: int
    digest: str
    def __post_init__(self):
        if type(self.revision) is not int or not 0 <= self.revision <= MAX_EVENTS or not isinstance(self.digest,str) or not re.fullmatch('[0-9a-f]{64}',self.digest):
            raise LedgerError('invalid pin')
        if self.revision == 0 and self.digest != ZERO:
            raise LedgerError('invalid genesis pin')

GENESIS = Pin(0,ZERO)

def canonical(x):
    return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()

def sha(b): return hashlib.sha256(b).hexdigest()

def integer(x,lo,hi): return type(x) is int and lo <= x <= hi

def hex64(x): return isinstance(x,str) and re.fullmatch('[0-9a-f]{64}',x) is not None

def _fresh(): return {'epoch':0,'owner':None,'expiry':0,'clock':0,'operations':{}}

def transition(state,event):
    """Strict synthetic single-owner, single-exposure protocol; no I/O."""
    if not isinstance(event,dict) or not integer(event.get('at'),state['clock'],2**63-1-MAX_TTL_MS):
        raise LedgerError('invalid/regressed store clock')
    kind=event.get('kind'); at=event['at']
    fields={
        'claim':{'kind','at','epoch','token','ttl'},
        'renew':{'kind','at','epoch','token','ttl'},
        'intent':{'kind','at','epoch','token','op','payload_sha'},
        'expose':{'kind','at','epoch','token','op'},
        'ack':{'kind','at','epoch','token','op','receipts'},
        'release':{'kind','at','epoch','token','reviewed'},
    }
    if kind not in fields or set(event)!=fields[kind] or not hex64(event['token']) or not integer(event['epoch'],1,MAX_EVENTS):
        raise LedgerError('invalid event shape')
    if kind=='claim':
        if state['owner'] is not None or event['epoch']!=state['epoch']+1 or not integer(event['ttl'],1000,MAX_TTL_MS):
            raise LedgerError('claim denied; no automatic takeover')
        state.update(epoch=event['epoch'],owner=event['token'],expiry=at+event['ttl'])
    else:
        if state['owner'] is None or event['epoch']!=state['epoch'] or not hmac.compare_digest(event['token'],state['owner']):
            raise LedgerError('wrong owner')
        # Known late ACK can be retained, but never authorize a new effect.
        if kind!='ack' and at>=state['expiry']: raise LedgerError('expired owner')
        if kind=='renew':
            if not integer(event['ttl'],1000,MAX_TTL_MS): raise LedgerError('invalid TTL')
            state['expiry']=at+event['ttl']
        elif kind=='release':
            if event['reviewed'] is not True or any(r['status']!='ack' for r in state['operations'].values()):
                raise LedgerError('unresolved evidence or missing review')
            state.update(owner=None,expiry=0)
        else:
            op=event['op']; ops=state['operations']
            if not hex64(op): raise LedgerError('invalid logical ID')
            if kind=='intent':
                if op in ops or not hex64(event['payload_sha']): raise LedgerError('duplicate or invalid intent')
                ops[op]={'epoch':state['epoch'],'status':'intent','payload_sha':event['payload_sha']}
            else:
                r=ops.get(op)
                if r is None or r['epoch']!=state['epoch'] or r['status']!=('intent' if kind=='expose' else 'exposed'):
                    raise LedgerError('invalid operation transition')
                if kind=='expose': r['status']='exposed'
                else:
                    ids=event['receipts']
                    if not isinstance(ids,list) or not 1<=len(ids)<=100 or any(not integer(i,1,2**63-1) for i in ids) or len(set(ids))!=len(ids):
                        raise LedgerError('invalid ACK evidence')
                    r.update(status='ack',receipts=list(ids))
    state['clock']=at
    return state

class DeltaLedger:
    def __init__(self,path,scope,key,*,clock,synthetic_only=False):
        if synthetic_only is not True or not callable(clock): raise LedgerError('explicit synthetic clock and opt-in required')
        if not isinstance(scope,str) or not re.fullmatch('[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',scope) or not isinstance(key,bytes) or len(key)!=32:
            raise LedgerError('invalid binding')
        self.path=Path(path).absolute(); self.scope=scope; self.clock=clock
        self.key=hmac.new(key,b'F.6.3a delta ledger\0'+scope.encode('ascii'),hashlib.sha256).digest()
        self._safe()
    def _safe(self):
        import stat
        s=self.path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_mode&0o077: raise LedgerError('unsafe reference file')
    def _genesis_tag(self):
        return hmac.new(self.key,canonical(["F.6.3b genesis",self.scope]),hashlib.sha256).hexdigest()
    @classmethod
    def create(cls,path,scope,key,**kw):
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600); os.close(fd)
        obj=cls(path,scope,key,**kw)
        with obj._tx() as db:
            db.execute('CREATE TABLE ledger_head (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, digest TEXT NOT NULL, genesis_tag TEXT NOT NULL)')
            db.execute('CREATE TABLE ledger_event (revision INTEGER PRIMARY KEY, previous TEXT NOT NULL, digest TEXT NOT NULL, blob BLOB NOT NULL)')
            db.execute('INSERT INTO ledger_head VALUES(1,0,?,?)',(ZERO,obj._genesis_tag()))
        return obj
    @contextmanager
    def _tx(self):
        self._safe()
        db=sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=5)
        try:
            db.execute('PRAGMA synchronous=FULL'); db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        finally: db.close()
    def _aad(self,rev,previous): return canonical(['F.6.3a',self.scope,rev,previous])
    def _replay(self,db,expected):
        if not isinstance(expected,Pin): raise LedgerError('independent exact pin required')
        head=db.execute('SELECT revision,digest,genesis_tag FROM ledger_head').fetchall()
        if len(head)!=1: raise LedgerError('pinned head mismatch')
        rev,digest,tag=head[0]
        if (Pin(rev,digest)!=expected or not hex64(tag)
                or not hmac.compare_digest(tag,self._genesis_tag())):
            raise LedgerError('pinned head or genesis binding mismatch')
        state=_fresh(); prior=GENESIS; total=0
        for rev,previous,digest,blob in db.execute('SELECT revision,previous,digest,blob FROM ledger_event ORDER BY revision'):
            total+=len(blob) if isinstance(blob,bytes) else MAX_TOTAL_BYTES+1
            if rev!=prior.revision+1 or rev>expected.revision or previous!=prior.digest or not isinstance(blob,bytes) or not 28<=len(blob)<=MAX_EVENT_BYTES+28 or total>MAX_TOTAL_BYTES or sha(blob)!=digest:
                raise LedgerError('event chain integrity/bound failed')
            try:
                raw=AESGCM(self.key).decrypt(blob[:12],blob[12:],self._aad(rev,previous))
                event=json.loads(raw)
                if canonical(event)!=raw: raise LedgerError('noncanonical event')
                transition(state,event)
            except Exception as exc: raise LedgerError('event authentication/replay failed') from exc
            prior=Pin(rev,digest)
        if prior!=expected: raise LedgerError('incomplete event chain')
        return state,total
    def inspect(self,expected):
        with self._tx() as db:
            state,_=self._replay(db,expected)
            # Never export the owner credential through evidence.
            return {**state,'owner':state['owner'] is not None}
    def append(self,expected,command,*,_fault=None):
        """Only synthetic fault hooks; no network or send authorization."""
        if not isinstance(command,dict) or 'at' in command: raise LedgerError('clock supplied only by store fixture')
        # Freeze input before transaction; caller mutation cannot change event.
        try: command=json.loads(canonical(command))
        except Exception as exc: raise LedgerError('invalid command') from exc
        with self._tx() as db:
            state,total=self._replay(db,expected)
            at=self.clock(); event={**command,'at':at}
            previous_expiry=state['expiry']
            transition(state,event)
            rev=expected.revision+1
            if rev>MAX_EVENTS: raise LedgerError('event capacity exhausted')
            raw=canonical(event)
            if len(raw)>MAX_EVENT_BYTES or total+len(raw)+28>MAX_TOTAL_BYTES: raise LedgerError('byte capacity exhausted')
            nonce=secrets.token_bytes(12)
            blob=nonce+AESGCM(self.key).encrypt(nonce,raw,self._aad(rev,expected.digest))
            pin=Pin(rev,sha(blob))
            db.execute('INSERT INTO ledger_event VALUES(?,?,?,?)',(rev,expected.digest,pin.digest,blob))
            cur=db.execute('UPDATE ledger_head SET revision=?,digest=? WHERE id=1 AND revision=? AND digest=?',(rev,pin.digest,expected.revision,expected.digest))
            if cur.rowcount!=1: raise LedgerError('CAS not confirmed')
            # Check clock again before exposing successful durable state. Does
            # not prove expiry cannot occur during database commit/network I/O.
            now=self.clock()
            if not integer(now,at,2**63-1-MAX_TTL_MS): raise LedgerError('clock regressed')
            kind=event['kind']
            if kind=='claim' and now>=state['expiry']: raise LedgerError('lease expired before commit')
            if kind in ('renew','intent','expose','release') and now>=previous_expiry: raise LedgerError('previous lease expired before commit')
            if kind=='renew' and now>=state['expiry']: raise LedgerError('renewed lease expired before commit')
            if _fault is not None: _fault('before_commit',pin)
        if _fault is not None: _fault('after_commit',pin)
        return pin
