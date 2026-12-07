"""F.7c.5.4.5a bounded sealed incremental backup chains (synthetic only).

No pruning: periodic full snapshots bound recovery depth, not total
storage. Every predecessor must have an authenticated witness manifest.
Delta envelopes use existing authenticated encryption/signature framing
with a distinct document schema; a delta is never accepted as a full
bundle. Reconstruct full document, then independently replay all events.
"""
import json
from delta_ledger import LedgerError,canonical,sha,hex64
from segmented_fixture_ledger import GlobalPin
from segmented_backup_fixture import _seal,_open_bundle,verify_document,MAX_BUNDLE

MAX_DELTAS=16
MAX_CHAIN_BYTES=128*1024*1024
MUTABLE={'pin','events','rotations','anchor','state_tag','copy_order'}
DELTA_FIELDS={'version','scope','pin','previous','previous_sha','event','rotation',
              'anchor','state_tag','copy_order','config'}

def _normalize(doc): return json.loads(canonical(doc))

def _pin(doc): return GlobalPin(*doc['pin'])

def make_delta(old,new,previous_sha):
    return _make_delta_normalized(_normalize(old),_normalize(new),previous_sha)

def _make_delta_normalized(old,new,previous_sha):
    # Private fast path for documents already decoded from canonical
    # authenticated JSON or normalized from the locked primary export.
    a,b=_pin(old),_pin(new)
    if (not hex64(previous_sha) or set(old)!=set(new)
            or any(old[k]!=new[k] for k in old if k not in MUTABLE)
            or b.revision!=a.revision+1):
        raise LedgerError('incremental predecessor or invariant mismatch')
    events=new['events']; rotations=new['rotations']
    if events[:len(old['events'])]!=old['events'] or rotations[:len(old['rotations'])]!=old['rotations']:
        raise LedgerError('incremental history prefix changed')
    es=events[len(old['events']):]; rs=rotations[len(old['rotations']):]
    if len(es)+len(rs)!=1:
        raise LedgerError('incremental exactly one new revision required')
    row=(es or rs)[0]
    if row[0]!=b.revision or (es and row[1:3]!=[a.digest,b.digest]) or (rs and row[1:5]!=[b.digest,a.revision,a.digest,old['anchor']]):
        raise LedgerError('incremental row link mismatch')
    if new['anchor']!=(b.digest if rs else old['anchor']):
        raise LedgerError('incremental anchor mismatch')
    return dict(version=2,scope=new['scope'],pin=new['pin'],previous=old['pin'],
                previous_sha=previous_sha,event=es[0] if es else None,
                rotation=rs[0] if rs else None,anchor=new['anchor'],
                state_tag=new['state_tag'],copy_order=new['copy_order'],config=new['config'])

def apply_delta(old,delta,previous_sha):
    if (set(delta)!=DELTA_FIELDS or type(delta['version']) is not int or delta['version']!=2
            or delta['previous']!=old['pin'] or delta['previous_sha']!=previous_sha
            or delta['scope']!=old['scope'] or delta['config']!=old['config']
            or (delta['event'] is None)==(delta['rotation'] is None)):
        raise LedgerError('incremental predecessor binding mismatch')
    new=dict(old,pin=delta['pin'],anchor=delta['anchor'],state_tag=delta['state_tag'],
             copy_order=delta['copy_order'],events=list(old['events']),rotations=list(old['rotations']))
    if delta['event'] is not None: new['events'].append(delta['event'])
    else: new['rotations'].append(delta['rotation'])
    if make_delta(old,new,previous_sha)!=delta:
        raise LedgerError('incremental delta content mismatch')
    if len(canonical(new))>MAX_BUNDLE-128:
        raise LedgerError('incremental reconstructed size exceeded')
    return new

def _apply_delta_normalized(old,delta,previous_sha):
    if (set(delta)!=DELTA_FIELDS or type(delta['version']) is not int or delta['version']!=2
            or delta['previous']!=old['pin'] or delta['previous_sha']!=previous_sha
            or delta['scope']!=old['scope'] or delta['config']!=old['config']
            or (delta['event'] is None)==(delta['rotation'] is None)):
        raise LedgerError('incremental predecessor binding mismatch')
    new=dict(old,pin=delta['pin'],anchor=delta['anchor'],state_tag=delta['state_tag'],
             copy_order=delta['copy_order'],events=list(old['events']),rotations=list(old['rotations']))
    if delta['event'] is not None: new['events'].append(delta['event'])
    else: new['rotations'].append(delta['rotation'])
    if _make_delta_normalized(old,new,previous_sha)!=delta:
        raise LedgerError('incremental delta content mismatch')
    if len(canonical(new))>MAX_BUNDLE-128:
        raise LedgerError('incremental reconstructed size exceeded')
    return new

def _decode(b,v,p,data):
    try: return _open_bundle(v.scope,p,data,b.reviewer.public_key(),b.key)
    except LedgerError: raise
    except Exception as exc: raise LedgerError('incremental envelope authentication failed') from exc

def read_chain(b,v,cur,p,config,*,candidate=False):
    """Witness row already locked. Only the candidate tip may lack manifest."""
    full,tip,report,_=_read_chain(b,v,cur,p,config,candidate=candidate)
    return full,tip,report

def _read_chain(b,v,cur,p,config,*,candidate=False):
    """Internal variant returns the authenticated tip document as well."""
    from automatic_backup_fixture import manifest_locked
    chain=[]; total=0; tip=None; tip_doc=None; expected_sha=None; at=p
    with b.store._tx() as bc:
        while True:
            data=b.store._read(bc,at)
            digest=sha(data); total+=len(data)
            if total>MAX_CHAIN_BYTES: raise LedgerError('incremental chain byte bound exceeded')
            if expected_sha is not None and digest!=expected_sha:
                raise LedgerError('incremental predecessor digest mismatch')
            if not (candidate and not chain and at==p):
                if manifest_locked(v,cur,at)!=(digest,len(data)):
                    raise LedgerError('incremental manifest mismatch')
            doc=_decode(b,v,at,data)
            if doc.get('pin')!=[at.revision,at.digest] or doc.get('scope')!=v.scope or doc.get('config')!=config:
                raise LedgerError('incremental envelope identity mismatch')
            if tip is None:
                tip=data
                tip_doc=doc
            if type(doc.get('version')) is not int:
                raise LedgerError('incremental version invalid')
            if doc['version']==1:
                full=doc; prior_sha=digest; break
            if (doc['version']!=2 or set(doc)!=DELTA_FIELDS
                    or len(chain)>=MAX_DELTAS or not hex64(doc['previous_sha'])):
                raise LedgerError('incremental chain format or depth exceeded')
            previous=GlobalPin(*doc['previous'])
            if previous.revision!=at.revision-1:
                raise LedgerError('incremental revision gap')
            chain.append((doc,digest)); expected_sha=doc['previous_sha']; at=previous
    for delta,digest in reversed(chain):
        full=_apply_delta_normalized(full,delta,prior_sha)
        prior_sha=digest
    report=verify_document(full,v,p,config,b.ledger_key,b.public_key,b.reviewer.public_key(),len(tip))
    return full,tip,dict(report,chain_depth=len(chain),chain_bytes=total),tip_doc

def save_incremental(b,v,cur,p,config,doc,predecessor):
    if cur is None: raise LedgerError('locked witness required for incremental backup')
    doc=_normalize(doc)
    prior=None
    if predecessor is not None:
        prior,prior_data,report=read_chain(b,v,cur,predecessor,config)
        delta=_make_delta_normalized(prior,doc,sha(prior_data))
        # Only full snapshot if depth reached or the delta is not smaller.
        envelope=delta if report['chain_depth']<MAX_DELTAS and len(canonical(delta))<len(canonical(doc)) else doc
    else: envelope=doc
    with b.store._tx() as bc:
        bc.execute('SELECT pin FROM f75_backup.bundle WHERE scope=%s AND revision=%s',(v.scope,p.revision))
        row=bc.fetchone()
        if row is None:
            data=_seal(v.scope,p,envelope,b.reviewer,b.key)
            bc.execute('INSERT INTO f75_backup.bundle(scope,revision,pin,digest,blob) VALUES(%s,%s,%s,%s,%s) ON CONFLICT(scope,revision) DO NOTHING',
                       (v.scope,p.revision,p.digest,sha(data),data))
        else:
            if row[0]!=p.digest: raise LedgerError('incremental revision conflict')
            data=b.store._read(bc,p)
        if b.store._read(bc,p)!=data: raise LedgerError('incremental stored bytes conflict')
    # Committed readback plus every ancestor and full replay.
    restored,actual,report,tip_doc=_read_chain(b,v,cur,p,config,candidate=True)
    if actual!=data or restored!=doc:
        raise LedgerError('incremental reconstructed document differs')
    # Refuse a full-to-delta or delta-to-full substitution after publication:
    # exact bytes survive lost replies, but must obey the expected chain type.
    if tip_doc!=envelope:
        raise LedgerError('incremental existing envelope differs')
    return sha(actual),len(actual)

def recover_full(v,b,*,reviewed=False):
    """Materialize a compatible signed full bundle without primary access.

    Requires trusted reviewer signing key for the new envelope. The returned
    bytes are not the stored tip or its manifest hash; no storage mutation.
    """
    from automatic_backup_fixture import required_locked
    if reviewed is not True or b.incremental is not True:
        raise LedgerError('explicit incremental recovery review required')
    with v._tx() as cur:
        p,pending,config,_=v._read(cur)
        if pending is not None: raise LedgerError('pending witness blocks backup recovery')
        if required_locked(v,cur) is not b:
            raise LedgerError('exact incremental backup binding required')
        doc,tip,report=read_chain(b,v,cur,p,config)
        full=_seal(v.scope,p,doc,b.reviewer,b.key)
        return full,dict(report,stored_tip_sha=sha(tip),full_bundle_bytes=len(full),
                         authorized_to_send=False)
