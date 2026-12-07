"""F.7c.5.3 sealed full-history backup and offline read-only reconstruction.

Synthetic scope, bounded full backup, exact independent witness pin.
No automatic restore to a writer, no key export, no live transport.
"""
import base64
import hashlib
import hmac
import json
import secrets
import tempfile
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from delta_ledger import LedgerError,Pin,canonical,sha,MAX_EVENTS,MAX_EVENT_BYTES,MAX_TOTAL_BYTES
from segmented_fixture_ledger import GlobalPin,SegmentedFixtureLedger
from rotating_segment_ledger import RotatingSegmentLedger,DOMAIN,_new_digest,_restore_rotation
from segment_history_fixture import _audit_locked,MAX_AUDIT_ROWS
from cold_archive import _inventory,_state_tag
from cold_archive_store import ColdArchiveStore,HEADER,MAGIC as ARCHIVE_MAGIC
from replay_checkpoint import _open,_copy_order
from global_pin_witness_fixture import GlobalPinWitness,config_locked
from mandatory_witness_fixture import identity,marker
from completion_capacity_fixture import _enabled
from lease_boundary_fixture import policy,_validate
from retained_rotation_fixture import rotation_allowed
from parallel_manual_ledger import ParallelManualLedger

MAGIC=b'F75BACK1\x00'
MAX_BUNDLE=64*1024*1024
MAX_INPUT=32*1024*1024

def _b64(b): return base64.b64encode(b).decode('ascii')
def _un64(s):
    if type(s) is not str or len(s)>MAX_BUNDLE: raise LedgerError('backup encoding bound')
    b=base64.b64decode(s,validate=True)
    if _b64(b)!=s: raise LedgerError('noncanonical backup encoding')
    return b

def _aad(scope,p):
    return canonical(['F.7c.5.3 sealed backup v1',scope,p.revision,p.digest])

def _key(key,scope):
    if type(key) is not bytes or len(key)!=32: raise LedgerError('separate backup key required')
    return hmac.new(key,b'F75 backup\0'+scope.encode(),hashlib.sha256).digest()

def _signed(scope,p,blob):
    return canonical([_aad(scope,p).hex(),sha(blob),len(blob)])

def _seal(scope,p,doc,reviewer,key):
    raw=canonical(doc)
    if len(raw)>MAX_BUNDLE-128: raise LedgerError('backup size exceeded')
    nonce=secrets.token_bytes(12)
    blob=nonce+AESGCM(_key(key,scope)).encrypt(nonce,raw,_aad(scope,p))
    return MAGIC+reviewer.sign(_signed(scope,p,blob))+blob

def _open_bundle(scope,p,data,reviewer,key):
    if type(data) is not bytes or not len(MAGIC)+92<len(data)<=MAX_BUNDLE or not data.startswith(MAGIC):
        raise LedgerError('invalid sealed backup')
    n=len(MAGIC); sig=data[n:n+64]; blob=data[n+64:]
    reviewer.verify(sig,_signed(scope,p,blob))
    raw=AESGCM(_key(key,scope)).decrypt(blob[:12],blob[12:],_aad(scope,p))
    doc=json.loads(raw)
    if canonical(doc)!=raw: raise LedgerError('noncanonical backup')
    return doc

def export_backup(w,p,v,reviewer,key,*,reviewed=False):
    if (reviewed is not True or type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger)
            or type(v) is not GlobalPinWitness or v.scope!=w.scope
            or type(p) is not GlobalPin or not isinstance(reviewer,Ed25519PrivateKey)
            or reviewer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=
               w.reviewer_key.public_bytes(Encoding.Raw,PublicFormat.Raw)):
        raise LedgerError('explicit independent backup review required')
    if v.verify_current(w,reviewed=True)['pin']!=p: raise LedgerError('exact confirmed backup pin required')
    with w._tx() as cur:
        config=config_locked(w,cur)
        if v.evidence()!=(p,None,config): raise LedgerError('backup witness binding changed')
        doc=backup_document_locked(w,cur,p,v,config)
    data=_seal(w.scope,p,doc,reviewer,key)
    if v.evidence()!=(p,None,config): raise LedgerError('witness advanced during export')
    return data

def backup_document_locked(w,cur,p,v,expected_config):
    audit=_audit_locked(w,cur,p)
    state,total=w._replay(cur,p)
    config=config_locked(w,cur)
    if marker(cur,w.scope)!=identity(v) or config!=expected_config:
        raise LedgerError('backup witness binding changed')
    with w._store._directory() as fd:
        archive=w._store._read(fd,w._store.name(w._reader,w._base))
    if w._store._verify(w._reader,w._base,archive)!=_inventory(w._reader,w._base,*_open(w._reader,w._base,w._blob,w._signature)):
        raise LedgerError('backup base mismatch')
    if len(archive)+len(w._blob)+audit['retained_encrypted_bytes']>MAX_INPUT:
        raise LedgerError('backup input capacity exceeded')
    cur.execute('SELECT revision,previous,digest,blob FROM f73_fixture.event WHERE scope=%s ORDER BY revision',(w.scope,))
    events=[[r,prev,d,_b64(bytes(b))] for r,prev,d,b in cur]
    cur.execute('SELECT revision,digest,previous_revision,previous_digest,previous_anchor,blob,signature FROM f73_fixture.rotation WHERE scope=%s ORDER BY revision',(w.scope,))
    rotations=[[r,d,pr,pd,pa,_b64(bytes(b)),s] for r,d,pr,pd,pa,b,s in cur]
    doc=dict(version=1,scope=w.scope,pin=[p.revision,p.digest],
             base=[w._base.revision,w._base.digest],archive=_b64(archive),
             checkpoint=_b64(w._blob),checkpoint_signature=w._signature,
             guard=_enabled(cur,w.scope),lease_policy=policy(cur,w.scope),
             binding=identity(v),config=config,anchor=w._anchor,
             events=events,rotations=rotations,state_tag=_state_tag(w,state),
             copy_order=_copy_order(state))
    return doc

def _deny_connection():
    raise LedgerError('offline backup verification cannot connect to primary')

def verify_backup(data,v,ledger_key,public_key,reviewer_key,key,*,reviewed=False):
    if reviewed is not True or type(v) is not GlobalPinWitness:
        raise LedgerError('explicit offline backup review required')
    p,pending,config=v.evidence()
    if pending is not None: raise LedgerError('pending witness blocks backup recovery')
    result=verify_exact_bundle(data,v,p,config,ledger_key,public_key,reviewer_key,key)
    if v.evidence()!=(p,None,config): raise LedgerError('witness advanced during recovery')
    return result

def verify_exact_bundle(data,v,p,config,ledger_key,public_key,reviewer_key,key):
    """Internal replay against a pin/config already locked by trusted witness.
    Not a public recovery authorization; pending bundles are not confirmed."""
    try:
        doc=_open_bundle(v.scope,p,data,reviewer_key,key)
        return verify_document(doc,v,p,config,ledger_key,public_key,reviewer_key,len(data))
    except LedgerError: raise
    except Exception as exc: raise LedgerError('sealed backup verification failed') from exc

def verify_document(doc,v,p,config,ledger_key,public_key,reviewer_key,encoded_size):
    """Internal authenticated document replay; caller verifies envelope first."""
    try:
        if len(canonical(doc))>MAX_BUNDLE-128:
            raise LedgerError('reconstructed backup size exceeded')
        if (set(doc)!={'version','scope','pin','base','archive','checkpoint','checkpoint_signature',
                       'guard','lease_policy','binding','config','anchor','events','rotations','state_tag','copy_order'}
                or type(doc['version']) is not int or doc['version']!=1 or doc['scope']!=v.scope
                or doc['pin']!=[p.revision,p.digest] or doc['config']!=config
                or doc['binding']!=identity(v) or doc['guard'] is not True):
            raise LedgerError('backup manifest mismatch')
        if doc['lease_policy'] is not None: _validate(*doc['lease_policy'])
        base=Pin(*doc['base']); blob=_un64(doc['checkpoint']); sig=doc['checkpoint_signature']
        actual=sha(canonical(dict(scope=v.scope,base=doc['base'],base_checkpoint=sha(blob),
                     base_signature=sig,guard=doc['guard'],lease_policy=doc['lease_policy'])))
        if actual!=config: raise LedgerError('backup configuration mismatch')
        archive=_un64(doc['archive'])
        if not archive.startswith(ARCHIVE_MAGIC) or len(archive)<=HEADER:
            raise LedgerError('backup archive framing mismatch')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'archive'; root.mkdir(mode=0o700)
            runner=Path(tmp)/'runner'; runner.mkdir(mode=0o700)
            store=ColdArchiveStore(root,runner,synthetic_only=True)
            reader=ParallelManualLedger(_deny_connection,v.scope,ledger_key,public_key,reviewer_key,synthetic_only=True)
            store.save(reader,base,archive[HEADER:],archive[len(ARCHIVE_MAGIC):HEADER].hex(),reviewed=True)
            w=SegmentedFixtureLedger(_deny_connection,v.scope,ledger_key,public_key,reviewer_key,
                         base=base,store=store,blob=blob,signature=sig,reviewed=True,synthetic_only=True)
            state,base_bytes=_open(w._reader,base,blob,sig)
            prior=GlobalPin(base.revision,base.digest); anchor=w._anchor; event_key=w._segment_key
            events=doc['events']; rotations=doc['rotations']
            if (type(events) is not list or type(rotations) is not list
                    or len(events)+len(rotations)!=p.revision-base.revision
                    or len(events)+len(rotations)>MAX_AUDIT_ROWS):
                raise LedgerError('backup history count mismatch')
            byrev={}
            for kind,rows,width in (('event',events,4),('rotation',rotations,7)):
                last=base.revision
                for row in rows:
                    if (type(row) is not list or len(row)!=width or type(row[0]) is not int
                            or not last<row[0]<=p.revision or row[0] in byrev):
                        raise LedgerError('backup history sequence mismatch')
                    last=row[0]; byrev[last]=(kind,row)
            count=0; active_bytes=0; turns=0; total=len(archive)+len(blob)
            while prior.revision<p.revision:
                rev=prior.revision+1
                kind,row=byrev[rev]
                if kind=='event':
                    _,prev,d,encoded=row; b=_un64(encoded); total+=len(b)
                    count+=1; active_bytes+=len(b)
                    if (prev!=prior.digest or sha(b)!=d or not 28<=len(b)<=MAX_EVENT_BYTES+28
                            or count>MAX_EVENTS or active_bytes>MAX_TOTAL_BYTES):
                        raise LedgerError('backup event integrity failed')
                    aad=canonical(['F.7c.3.1 event',v.scope,anchor,rev,prev])
                    raw=AESGCM(event_key).decrypt(b[:12],b[12:],aad); event=json.loads(raw)
                    if canonical(event)!=raw: raise LedgerError('backup event encoding failed')
                    w._apply_event(state,event,prior)
                else:
                    _,d,pr,pd,pa,encoded,s=row; b=_un64(encoded); total+=len(b)
                    if (pr!=prior.revision or pd!=prior.digest or pa!=anchor or not count
                            or _new_digest(w,prior,anchor,b,s)!=d
                            or not rotation_allowed(w,prior,state,active_bytes)):
                        raise LedgerError('backup rotation integrity failed')
                    restored=_restore_rotation(w,prior,anchor,b,s)
                    if restored!=state or _copy_order(restored)!=_copy_order(state):
                        raise LedgerError('backup rotation state mismatch')
                    anchor=d; event_key=hmac.new(w.key,canonical([DOMAIN,'event',anchor]),hashlib.sha256).digest()
                    count=0; active_bytes=0; turns+=1
                if total>MAX_INPUT: raise LedgerError('backup replay capacity exceeded')
                prior=GlobalPin(rev,d)
            if (prior!=p or anchor!=doc['anchor'] or _state_tag(w,state)!=doc['state_tag']
                    or _copy_order(state)!=doc['copy_order']):
                raise LedgerError('backup terminal state mismatch')
            result=dict(**_inventory(w,p,state,active_bytes),rotations=turns,
                        active_events=count,backup_bytes=encoded_size,primary_connections=0)
        return result
    except LedgerError: raise
    except Exception as exc: raise LedgerError('sealed backup verification failed') from exc
