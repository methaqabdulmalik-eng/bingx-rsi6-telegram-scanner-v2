"""F.5.4b candidate, internal transactional codec; no independent transport or lease API.
Caller holds existing FencedVault BEGIN IMMEDIATE transaction throughout.
"""
import hashlib
import hmac
import json
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_HEAD = 64 * 1024 * 1024
MAX_JOURNAL = 4096
MAX_ROWS = MAX_JOURNAL + 64
MAX_MANIFEST = 2 * 1024 * 1024
TABLE = 'fenced_records_v2'

class RecordError(ValueError): pass

def canonical(v):
    return json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8')

def sha(b): return hashlib.sha256(b).hexdigest()

class RecordCodec:
    def __init__(self, scope, key):
        self.scope = scope
        self.row_key = hmac.digest(key, b'F54b/rows', 'sha256')
        self.manifest_key = hmac.digest(key, b'F54b/manifest', 'sha256')
        self.id_key = hmac.digest(key, b'F54b/ids', 'sha256')

    def _id(self, kind, name):
        return hmac.digest(self.id_key, canonical([kind,name]), 'sha256').hex()

    def _aad(self, kind, name, rev): return canonical(['F54b',self.scope,kind,name,rev])

    def _seal(self,key,kind,name,rev,value,limit):
        data=canonical(value)
        if len(data)>limit: raise RecordError('Record capacity exceeded')
        nonce=secrets.token_bytes(12)
        return nonce+AESGCM(key).encrypt(nonce,data,self._aad(kind,name,rev))

    def _open(self,key,kind,name,rev,blob,limit):
        if not isinstance(blob,bytes) or not 28<=len(blob)<=limit+28: raise RecordError('Invalid ciphertext size')
        try:
            data=AESGCM(key).decrypt(blob[:12],blob[12:],self._aad(kind,name,rev))
            obj=json.loads(data)
            if canonical(obj)!=data: raise RecordError('Noncanonical record')
            return obj
        except Exception as exc: raise RecordError('Record authentication failed') from exc

    def split(self,head):
        if not isinstance(head,dict) or type(head.get('version')) is not int or head['version']!=1 or head.get('scope')!=self.scope or not isinstance(head.get('journal'),dict): raise RecordError('Invalid head')
        if len(head['journal'])>MAX_JOURNAL or len(head)>65 or len(canonical(head))>MAX_HEAD: raise RecordError('Head capacity exceeded')
        result={}
        for kind,fields in [('state',{k:v for k,v in head.items() if k!='journal'}),('journal',head['journal'])]:
            for name,value in fields.items():
                if not isinstance(name,str) or not 1<=len(name)<=1024: raise RecordError('Invalid record name')
                rid=self._id(kind,name)
                if rid in result: raise RecordError('Record ID collision')
                result[rid]=[kind,name,value]
        return result

    def create_table(self,db):
        db.execute(f'CREATE TABLE {TABLE} (id TEXT PRIMARY KEY, rev INTEGER NOT NULL, blob BLOB NOT NULL)')

    def read(self,db,rev,expected_hash,blob):
        if type(rev) is not int or not 1<=rev<2**63 or not isinstance(blob,bytes) or sha(blob)!=expected_hash: raise RecordError('Head digest mismatch')
        m=self._open(self.manifest_key,'manifest','head',rev,blob,MAX_MANIFEST)
        if not isinstance(m,dict) or set(m)!={'format','rows'} or type(m['format']) is not int or m['format']!=2 or not isinstance(m['rows'],dict) or len(m['rows'])>MAX_ROWS: raise RecordError('Manifest schema mismatch')
        refs=m['rows']; count,total=db.execute(f'SELECT COUNT(*),COALESCE(SUM(length(blob)),0) FROM {TABLE}').fetchone()
        if count!=len(refs) or total>MAX_HEAD+8*1024*1024: raise RecordError('Record inventory/capacity mismatch')
        head={'journal':{}}; old={}
        for rid,rr,cipher in db.execute(f'SELECT id,rev,blob FROM {TABLE}'):
            if rid not in refs or type(rr) is not int or not 1<=rr<=rev or refs[rid]!=[rr,sha(cipher)]: raise RecordError('Record digest/revision mismatch')
            item=self._open(self.row_key,'row',rid,rr,cipher,MAX_HEAD)
            if not isinstance(item,list) or len(item)!=3: raise RecordError('Invalid record')
            kind,name,value=item
            if kind not in ('state','journal') or not isinstance(name,str) or self._id(kind,name)!=rid or (kind=='state' and name=='journal'): raise RecordError('Record identity mismatch')
            target=head if kind=='state' else head['journal']
            if name in target: raise RecordError('Duplicate record')
            target[name]=value; old[rid]=item
        if set(old)!=set(refs) or canonical(self.split(head))!=canonical(old): raise RecordError('Invalid reconstructed head')
        return head,refs,old

    def encode(self,db,rev,head,refs,old):
        if type(rev) is not int or not 1<=rev<2**63: raise RecordError('Revision exhausted')
        new=self.split(head)
        if set(old)-set(new): raise RecordError('Record deletion forbidden')
        updated={}
        for rid,item in new.items():
            if rid in old and canonical(old[rid])==canonical(item): updated[rid]=refs[rid]; continue
            blob=self._seal(self.row_key,'row',rid,rev,item,MAX_HEAD)
            db.execute(f'INSERT INTO {TABLE} VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET rev=excluded.rev,blob=excluded.blob',(rid,rev,blob))
            updated[rid]=[rev,sha(blob)]
        return self._seal(self.manifest_key,'manifest','head',rev,{'format':2,'rows':updated},MAX_MANIFEST)
