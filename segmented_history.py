"""F.5.5b.6 synthetic authenticated append-only archive segments.

The caller owns one SQLite transaction. Every index/read hashes every actual
ciphertext, not merely the authenticated manifest. No independent pin service.
"""
import hashlib
import hmac
import json
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from journal_history import History, MAX_ROWS, MAX_BYTES
from journal_compaction_plan import canonical, PlanError
from head_codec import pack, unpack

MANIFEST='f56_manifest'
SEGMENTS='f56_segments'
MAX_MANIFEST=2*1024*1024
MAX_SEGMENT_ROWS=4096

def sha(data):
    return hashlib.sha256(data).hexdigest()

def integer(value,lo,hi):
    return type(value) is int and lo<=value<=hi

def hexhash(value):
    return isinstance(value,str) and len(value)==64 and all(c in '0123456789abcdef' for c in value)

class SegmentedHistory(History):
    def __init__(self,scope,key,*,compact=False):
        super().__init__(scope,key,compact=compact)
        self.manifest_key=hmac.new(self.key,b'F.5.5b.6 manifest',hashlib.sha256).digest()
        self.segment_key=hmac.new(self.key,b'F.5.5b.6 segment',hashlib.sha256).digest()

    def init(self,db):
        db.execute(f'CREATE TABLE {MANIFEST} (id INTEGER PRIMARY KEY CHECK(id=1),generation INTEGER NOT NULL,blob BLOB NOT NULL)')
        db.execute(f'CREATE TABLE {SEGMENTS} (seq INTEGER PRIMARY KEY CHECK(seq>0),blob BLOB NOT NULL)')

    def _binding(self,kind,n):
        return canonical(['F.5.5b.6',self.scope,kind,n])

    def _seal(self,key,kind,n,plain):
        nonce=secrets.token_bytes(12)
        return nonce+AESGCM(key).encrypt(nonce,plain,self._binding(kind,n))

    def _open(self,key,kind,n,blob,limit):
        try:
            return unpack(AESGCM(key).decrypt(blob[:12],blob[12:],self._binding(kind,n)),limit)
        except Exception as exc:
            raise PlanError('Segment archive authentication failed') from exc

    def _manifest(self,db,ref):
        if (not isinstance(ref,dict) or set(ref)!={'generation','sha256','count'}
                or not integer(ref['generation'],1,MAX_ROWS//2)
                or not integer(ref['count'],2,MAX_ROWS) or not hexhash(ref['sha256'])):
            raise PlanError('Invalid segmented reference')
        records=db.execute(f'SELECT generation,blob FROM {MANIFEST}').fetchall()
        if len(records)!=1: raise PlanError('Missing segmented manifest')
        generation,blob=records[0]
        if (generation!=ref['generation'] or not isinstance(blob,bytes)
                or not 28<=len(blob)<=MAX_MANIFEST+28 or sha(blob)!=ref['sha256']):
            raise PlanError('Segmented manifest digest mismatch')
        try:
            desc=json.loads(self._open(self.manifest_key,'manifest',generation,blob,MAX_MANIFEST))
        except Exception as exc:
            raise PlanError('Invalid segmented manifest') from exc
        if not isinstance(desc,list) or len(desc)!=generation:
            raise PlanError('Segmented manifest length mismatch')
        count=0; size=2
        for seq,d in enumerate(desc,1):
            if (not isinstance(d,dict) or set(d)!={'seq','sha256','count','plain_bytes','cipher_bytes'}
                    or not integer(d['seq'],seq,seq) or not hexhash(d['sha256'])
                    or not integer(d['count'],2,MAX_SEGMENT_ROWS) or d['count']%2
                    or not integer(d['plain_bytes'],3,MAX_BYTES)
                    or not integer(d['cipher_bytes'],28,MAX_BYTES+28)):
                raise PlanError('Invalid segment descriptor')
            count+=d['count']; size+=d['plain_bytes']-2+(seq>1)
        if count!=ref['count'] or size>MAX_BYTES:
            raise PlanError('Segment archive bound exceeded')
        return desc

    def _verified(self,db,ref,*,decode):
        desc=self._manifest(db,ref)
        cursor=db.execute(f'SELECT seq,blob FROM {SEGMENTS} ORDER BY seq')
        rows={}
        for d in desc:
            record=cursor.fetchone()
            if record is None: raise PlanError('Missing segment')
            seq,blob=record
            if (seq!=d['seq'] or not isinstance(blob,bytes) or len(blob)!=d['cipher_bytes']
                    or sha(blob)!=d['sha256']):
                raise PlanError('Segment ciphertext digest mismatch')
            if decode:
                try:
                    plain=self._open(self.segment_key,'segment',seq,blob,MAX_BYTES)
                    part=json.loads(plain)
                except Exception as exc:
                    raise PlanError('Invalid segment contents') from exc
                if (len(plain)!=d['plain_bytes'] or not isinstance(part,dict)
                        or len(part)!=d['count'] or canonical(part)!=plain or not rows.keys().isdisjoint(part)):
                    raise PlanError('Segment count, encoding or identity mismatch')
                self._validate(part)
                rows.update(part)
        if cursor.fetchone() is not None: raise PlanError('Unexpected extra segment')
        if not decode: return desc,None,None
        targets=self._validate(rows)
        if len(rows)!=ref['count'] or len(canonical(rows))>MAX_BYTES:
            raise PlanError('Segment archive count or capacity mismatch')
        return desc,rows,(frozenset(rows),frozenset(targets))

    def read(self,db,ref):
        _,rows,_=self._verified(db,ref,decode=True)
        return rows

    def index(self,db,ref):
        # Cache immutable derived identities only; authenticate manifest and
        # hash EVERY segment on each lookup, including warm-cache lookups.
        if not isinstance(ref,dict): raise PlanError('Invalid segmented reference')
        key=(ref.get('generation'),ref.get('sha256'),ref.get('count'),MAX_ROWS,MAX_BYTES)
        cached=self._cached_index
        if cached is not None and cached[0]==key:
            self._verified(db,ref,decode=False)
            return cached[1]
        _,_,index=self._verified(db,ref,decode=True)
        self._cached_index=(key,index)
        return index

    def append(self,db,old_ref,new_rows):
        if not db.in_transaction: raise PlanError('Segment append requires transaction')
        if not isinstance(new_rows,dict) or not 2<=len(new_rows)<=MAX_SEGMENT_ROWS or len(new_rows)%2:
            raise PlanError('Segment row bound exceeded')
        if old_ref is None:
            if db.execute(f'SELECT 1 FROM {MANIFEST}').fetchone() or db.execute(f'SELECT 1 FROM {SEGMENTS}').fetchone():
                raise PlanError('Existing archive requires exact reference')
            desc=[]; old={}
        else:
            desc,old,_=self._verified(db,old_ref,decode=True)
        self._validate(new_rows)
        if not old.keys().isdisjoint(new_rows): raise PlanError('Historical duplicate')
        rows={**old,**new_rows}
        self._validate(rows)
        if len(canonical(rows))>MAX_BYTES: raise PlanError('Segment archive byte capacity exceeded')
        seq=len(desc)+1
        plain=canonical(new_rows)
        blob=self._seal(self.segment_key,'segment',seq,pack(plain,MAX_BYTES,compact=self.compact))
        desc.append(dict(seq=seq,sha256=sha(blob),count=len(new_rows),plain_bytes=len(plain),cipher_bytes=len(blob)))
        # JSON list may be uncompressed; _open accepts bounded raw plaintext.
        mp=canonical(desc)
        if len(mp)>MAX_MANIFEST: raise PlanError('Manifest capacity exceeded')
        manifest=self._seal(self.manifest_key,'manifest',seq,mp)
        db.execute(f'INSERT INTO {SEGMENTS} VALUES(?,?)',(seq,blob))
        if old_ref is None: db.execute(f'INSERT INTO {MANIFEST} VALUES(1,?,?)',(seq,manifest))
        else:
            cur=db.execute(f'UPDATE {MANIFEST} SET generation=?,blob=? WHERE id=1 AND generation=?',(seq,manifest,old_ref['generation']))
            if cur.rowcount!=1: raise PlanError('Manifest CAS failed')
        ref=dict(generation=seq,sha256=sha(manifest),count=len(rows))
        if self.read(db,ref)!=rows: raise PlanError('Segment append verification failed')
        return ref,rows
