"""F.7-FINAL incremental encrypted checkpoint candidate. Synthetic only.
Store immutable keyed content chunks plus one encrypted manifest per revision.
Reconstruct exact legacy P13 ciphertext for existing receipt/witness validators.
Never prune, migrate, authorize sending or connect to a live provider.
"""
import base64
import hashlib
import hmac
import json
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from delta_ledger import LedgerError,Pin,canonical,sha,hex64
from postgres_checkpoint import PostgresCheckpoint,SnapshotPin
from postgres_ledger import PostgresLedger
from final_integration_fixture import FinalFixtureLedger
from admission_checkpoint import AdmissionCheckpoint
from owned_checkpoint_ledger import MAX_SNAPSHOT_TOTAL
from session_state import NAMES,MAX_BYTES,MAGIC,aad,seal

CHUNK_BYTES=4096
MANIFEST_MAGIC=b'F7I1'
MAX_REFS=MAX_BYTES//CHUNK_BYTES+len(NAMES)

class IncrementalCheckpoint(PostgresCheckpoint):
    def __init__(self,ledger,*,synthetic_only=False):
        super().__init__(ledger,synthetic_only=synthetic_only)
        self.chunk_key=hmac.new(self.key,b'F7 incremental chunk encryption',hashlib.sha256).digest()
        self.id_key=hmac.new(self.key,b'F7 incremental chunk identity',hashlib.sha256).digest()
        self.manifest_key=hmac.new(self.key,b'F7 incremental manifest encryption',hashlib.sha256).digest()

    def _id(self,data):
        return hmac.new(self.id_key,data,hashlib.sha256).hexdigest()

    def _chunk_aad(self,cid):
        return canonical(['F7 incremental chunk',self.ledger.scope,cid])

    def _manifest_aad(self,pin):
        return canonical(['F7 incremental manifest',self.ledger.scope,pin.ledger.revision,pin.ledger.digest,pin.digest])

    def _open_chunk(self,cid,blob):
        try:
            blob=bytes(blob)
            if not hex64(cid) or not 29<=len(blob)<=CHUNK_BYTES+28:
                raise LedgerError('invalid chunk bound')
            raw=AESGCM(self.chunk_key).decrypt(blob[:12],blob[12:],self._chunk_aad(cid))
            if not 1<=len(raw)<=CHUNK_BYTES or not hmac.compare_digest(self._id(raw),cid):
                raise LedgerError('chunk identity mismatch')
            return raw
        except Exception as exc:
            raise LedgerError('incremental chunk authentication failed') from exc

    def _rows(self,cur,ids):
        if not ids: return {}
        cur.execute('SELECT chunk_id,blob FROM f63_candidate.snapshot_chunk WHERE scope=%s AND chunk_id=ANY(%s)',
                    (self.ledger.scope,sorted(ids)))
        rows={cid:self._open_chunk(cid,blob) for cid,blob in cur}
        if not set(rows)<=set(ids): raise LedgerError('unexpected chunk')
        return rows

    def _manifest(self,pin,data):
        try:
            blob=bytes(data)
            if not 32<=len(blob)<=MAX_BYTES or not blob.startswith(MANIFEST_MAGIC):
                raise LedgerError('invalid manifest envelope')
            raw=AESGCM(self.manifest_key).decrypt(blob[4:16],blob[16:],self._manifest_aad(pin))
            m=json.loads(raw)
            if (canonical(m)!=raw or set(m)!={'version','nonce','files'}
                    or type(m['version']) is not int or m['version']!=1
                    or not isinstance(m['nonce'],str) or len(m['nonce'])!=24
                    or bytes.fromhex(m['nonce']).hex()!=m['nonce']
                    or not isinstance(m['files'],dict) or set(m['files'])!=set(NAMES)):
                raise LedgerError('invalid manifest structure')
            refs=[]
            for n in NAMES:
                seq=m['files'][n]
                if not isinstance(seq,list) or not seq or len(seq)>MAX_REFS or not all(hex64(cid) for cid in seq):
                    raise LedgerError('invalid chunk sequence')
                refs.extend(seq)
            if len(refs)>MAX_REFS: raise LedgerError('manifest reference limit exceeded')
            return m,set(refs)
        except Exception as exc:
            raise LedgerError('incremental manifest authentication failed') from exc

    def _materialize(self,cur,pin,data):
        m,ids=self._manifest(pin,data)
        chunks=self._rows(cur,ids)
        if set(chunks)!=ids: raise LedgerError('incremental chunk missing')
        files={}; total=0
        for name in NAMES:
            seq=m['files'][name]
            if any(len(chunks[cid])!=CHUNK_BYTES for cid in seq[:-1]):
                raise LedgerError('noncanonical chunk boundary')
            total+=sum(len(chunks[cid]) for cid in seq)
            if total>MAX_BYTES: raise LedgerError('reconstructed state exceeds bound')
            files[name]=base64.b64encode(b''.join(chunks[cid] for cid in seq)).decode('ascii')
        raw=json.dumps(files,separators=(',',':')).encode('ascii')
        if len(raw)>MAX_BYTES: raise LedgerError('reconstructed bundle exceeds bound')
        # The original nonce is retained in the authenticated manifest.
        # Re-encrypt ONLY its identical original plaintext/AAD; hash match
        # is independently pinned. No new plaintext uses the old nonce.
        nonce=bytes.fromhex(m['nonce'])
        blob=MAGIC+nonce+AESGCM(self.key).encrypt(nonce,raw,aad(self._binding(pin.ledger),pin.ledger.revision))
        if sha(blob)!=pin.digest: raise LedgerError('reconstructed snapshot pin mismatch')
        return blob

    def encode(self,cur,root,pin,blob):
        if sha(blob)!=pin.digest or not blob.startswith(MAGIC):
            raise LedgerError('exact sealed snapshot required')
        nonce=blob[4:16]
        raw=AESGCM(self.key).decrypt(nonce,blob[16:],aad(self._binding(pin.ledger),pin.ledger.revision))
        files=json.loads(raw)
        if set(files)!=set(NAMES): raise LedgerError('unexpected sealed files')
        manifest=dict(version=1,nonce=nonce.hex(),files={})
        chunks={}
        for n in NAMES:
            data=base64.b64decode(files[n],validate=True)
            if not data: raise LedgerError('empty checkpoint file')
            seq=[]
            for start in range(0,len(data),CHUNK_BYTES):
                part=data[start:start+CHUNK_BYTES]; cid=self._id(part)
                if cid in chunks and chunks[cid]!=part: raise LedgerError('chunk identity collision')
                chunks[cid]=part; seq.append(cid)
            manifest['files'][n]=seq
        existing=self._rows(cur,set(chunks))
        for cid,part in chunks.items():
            if cid in existing:
                if existing[cid]!=part: raise LedgerError('chunk content conflict')
            else:
                rnd=secrets.token_bytes(12)
                encrypted=rnd+AESGCM(self.chunk_key).encrypt(rnd,part,self._chunk_aad(cid))
                cur.execute('INSERT INTO f63_candidate.snapshot_chunk(scope,chunk_id,blob) VALUES(%s,%s,%s)',
                            (self.ledger.scope,cid,encrypted))
                if cur.rowcount!=1: raise LedgerError('chunk insertion failed')
        rnd=secrets.token_bytes(12)
        packed=MANIFEST_MAGIC+rnd+AESGCM(self.manifest_key).encrypt(rnd,canonical(manifest),self._manifest_aad(pin))
        if self._materialize(cur,pin,packed)!=blob:
            raise LedgerError('incremental round trip differs')
        return packed

class IncrementalFixtureLedger(FinalFixtureLedger):
    def __init__(self,connect,scope,key,supervisor_key,rejection_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,supervisor_key,rejection_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F7-FINAL incremental immutable chunks',hashlib.sha256).digest()
        self.checkpoint=IncrementalCheckpoint(self,synthetic_only=True)
        self.binding_key=hmac.new(self.key,b'operation binding',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F7-FINAL incremental genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['F7-FINAL incremental ledger',self.scope,rev,previous])

    def _store_snapshot(self,cur,root,ledger_pin,previous):
        c=self.checkpoint
        actual,old_blob=c._latest(cur)
        if actual!=previous: raise LedgerError('exact previous snapshot pin required')
        anchors=c._anchors(root)
        if previous is not None:
            prior=c._decode_anchors(previous,old_blob)
            for n,(g,d) in anchors.items():
                pg,pd=prior[n]
                if g<pg or (g==pg and d!=pd): raise LedgerError('checkpoint rollback or divergence')
        blob=seal(root,c.key,c._binding(ledger_pin),ledger_pin.revision)
        pin=SnapshotPin(ledger_pin,sha(blob))
        if c._decode_anchors(pin,blob)!=anchors: raise LedgerError('snapshot verification mismatch')
        packed=c.encode(cur,root,pin,blob)
        cur.execute('SELECT COALESCE(sum(octet_length(blob)),0) FROM f63_candidate.snapshot WHERE scope=%s',(self.scope,))
        manifests=cur.fetchone()[0]
        cur.execute('SELECT COALESCE(sum(octet_length(blob)),0) FROM f63_candidate.snapshot_chunk WHERE scope=%s',(self.scope,))
        chunks=cur.fetchone()[0]
        if manifests+chunks+len(packed)>MAX_SNAPSHOT_TOTAL:
            raise LedgerError('incremental snapshot capacity exhausted; no eviction')
        cur.execute('INSERT INTO f63_candidate.snapshot(scope,revision,ledger_digest,snapshot_digest,blob) VALUES(%s,%s,%s,%s,%s)',
                    (self.scope,ledger_pin.revision,ledger_pin.digest,pin.digest,packed))
        if cur.rowcount!=1: raise LedgerError('manifest insertion failed')
        if previous is None:
            state,_=PostgresLedger._replay(self,cur,ledger_pin)
            self._verify_snapshot(cur,ledger_pin,state,self._journal(cur,state))
        return pin

def audit_inventory(cp):
    """Explicit complete authenticated inventory, including all historical manifests.
    Logical ciphertext sizes, not physical database size, billed egress or latency.
    """
    if not isinstance(cp,AdmissionCheckpoint) or not isinstance(cp.ledger,IncrementalFixtureLedger):
        raise LedgerError('explicit incremental fixture required')
    with cp._lock:
        cp._guard(); v=cp.ledger
        with v._tx() as cur:
            state,event_bytes=v._replay(cur,cp.pin.ledger)
            cur.execute('SELECT revision,ledger_digest,snapshot_digest,blob FROM f63_candidate.snapshot WHERE scope=%s ORDER BY revision',(v.scope,))
            rows=cur.fetchall()
            if len(rows)!=cp.pin.ledger.revision+1: raise LedgerError('manifest inventory incomplete')
            cur.execute('SELECT revision,digest FROM f63_candidate.event WHERE scope=%s ORDER BY revision',(v.scope,))
            chain={0:'0'*64,**dict(cur.fetchall())}
            full=0; manifests=0; referenced=set()
            for i,(rev,ld,sd,data) in enumerate(rows):
                if rev!=i or chain.get(rev)!=ld: raise LedgerError('manifest ledger lineage mismatch')
                pin=SnapshotPin(Pin(rev,ld),sd)
                _,ids=v.checkpoint._manifest(pin,data)
                referenced.update(ids)
                blob=v.checkpoint._materialize(cur,pin,data)
                v.checkpoint._decode_anchors(pin,blob)
                full+=len(blob); manifests+=len(data)
            cur.execute('SELECT chunk_id,octet_length(blob) FROM f63_candidate.snapshot_chunk WHERE scope=%s',(v.scope,))
            lengths=dict(cur.fetchall())
            if set(lengths)!=referenced: raise LedgerError('orphan or missing chunks')
            chunks=sum(lengths.values()); stored=manifests+chunks
            cur.execute('SELECT COALESCE(sum(octet_length(blob)),0) FROM f63_candidate.operation_binding WHERE scope=%s',(v.scope,))
            bindings=cur.fetchone()[0]
            report=dict(revision=cp.pin.ledger.revision,snapshots=len(rows),unique_chunks=len(lengths),
                        full_snapshot_bytes=full,manifest_bytes=manifests,chunk_bytes=chunks,
                        snapshot_bytes=stored,event_bytes=event_bytes,binding_bytes=bindings,
                        total_payload_bytes=stored+event_bytes+bindings,
                        snapshot_limit=MAX_SNAPSHOT_TOTAL,near_capacity=stored*5>=MAX_SNAPSHOT_TOTAL*4,
                        savings_percent=round((1-stored/full)*100,3))
        if cp.coordinator.witness.current()!=cp.pin: raise LedgerError('witness changed during inventory')
        return report
