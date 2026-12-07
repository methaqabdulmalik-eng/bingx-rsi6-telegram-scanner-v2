"""F.7c.5.4.3 independent synthetic database fence, no activation.

The witness authenticates the active database identity and monotonic fence
epoch. A reviewed transfer retires it to a quarantined destination; neither
database may prepare writes thereafter. Same-host database identity is not
remote provider attestation. Trusted adapters and witness credentials only.
"""
import hmac
import json
from delta_ledger import LedgerError,canonical,hex64,integer,sha

def db_identity(cur):
    cur.execute("SELECT current_database(),oid::bigint,inet_server_addr() IS NULL FROM pg_database WHERE datname=current_database()")
    row=cur.fetchone()
    if row is None or row[2] is not True: raise LedgerError('local synthetic database identity required')
    return [row[0],row[1]]

def _valid_db(x):
    return (type(x) is list and len(x)==2 and type(x[0]) is str
            and 1<=len(x[0])<=63 and integer(x[1],1,2**32-1))

def _tag(v,raw):
    return v._tag(b'F75 database fence v1\0'+raw)

def read_locked(v,cur):
    cur.execute('SELECT body,tag FROM f75_witness.database_fence WHERE scope=%s FOR UPDATE',(v.scope,))
    row=cur.fetchone()
    if row is None: return None
    raw=bytes(row[0])
    if len(raw)>4096 or not hmac.compare_digest(_tag(v,raw),row[1]):
        raise LedgerError('database fence authentication failed')
    try:
        d=json.loads(raw)
        if (canonical(d)!=raw or set(d)!=({'scope','epoch','status','source','target','pin','backup_sha'} | ({'activation'} if d.get('status') in ('activating','activated') else set()))
                or d['scope']!=v.scope or not integer(d['epoch'],1,2**63-1)
                or not _valid_db(d['source']) or d['status'] not in ('active','quarantined','activating','activated')
                or type(d['pin']) is not list or len(d['pin'])!=2
                or not integer(d['pin'][0],1,2**63-1) or not hex64(d['pin'][1])):
            raise LedgerError('invalid database fence')
        if d['status']=='active':
            if d['epoch']!=1 or d['target'] is not None or d['backup_sha'] is not None:
                raise LedgerError('invalid initial fence')
        else:
            if (d['epoch']!={'quarantined':2,'activating':3,'activated':4}[d['status']]
                    or not _valid_db(d['target']) or d['target']==d['source']
                    or not hex64(d['backup_sha'])):
                raise LedgerError('invalid transferred fence')
            if d['status'] in ('activating','activated'):
                a=d['activation']
                if (type(a) is not dict or set(a)!={'command_sha','owner_epoch','runner','token_sha'}
                        or not integer(a['owner_epoch'],2,16384)
                        or not all(hex64(a[k]) for k in ('command_sha','runner','token_sha'))):
                    raise LedgerError('invalid activation binding')
        return d
    except LedgerError: raise
    except Exception as exc: raise LedgerError('invalid database fence encoding') from exc

def guard_locked(v,cur,writer,command_sha=None,confirmed_state=None):
    d=read_locked(v,cur)
    if d is None: return None
    if d['status']=='active' and writer==d['source']: return d
    if d['status']=='activated' and writer==d['target']: return d
    if d['status']=='activating' and writer==d['target']:
        a=d['activation']
        if command_sha==a['command_sha']: return d
        if (confirmed_state is not None and confirmed_state['epoch']==a['owner_epoch']
                and confirmed_state.get('segment_runner')==a['runner']
                and sha(confirmed_state['owner'].encode('ascii'))==a['token_sha']):
            return d
    raise LedgerError('database writer fenced; no activation authority')

def check_writer(v,writer,command_sha=None):
    with v._tx() as cur:
        v._read(cur)
        return guard_locked(v,cur,writer,command_sha=command_sha)

def replace_locked(v,cur,old,new):
    raw=canonical(new)
    cur.execute('UPDATE f75_witness.database_fence SET body=%s,tag=%s WHERE scope=%s AND tag=%s',
                (raw,_tag(v,raw),v.scope,_tag(v,canonical(old))))
    if cur.rowcount!=1: raise LedgerError('database fence CAS failed')

def fence_view(v):
    with v._tx() as cur:
        v._read(cur)
        d=read_locked(v,cur)
    return d

def enable_fence(w,p,v,*,reviewed=False):
    from global_pin_witness_fixture import GlobalPinWitness,config_locked
    from mandatory_witness_fixture import identity,marker
    if reviewed is not True or type(v) is not GlobalPinWitness:
        raise LedgerError('explicit database fence enrollment required')
    v._binding(w)
    if v.verify_current(w,reviewed=True)['pin']!=p:
        raise LedgerError('exact confirmed source pin required')
    with w._tx() as primary:
        w._replay(primary,p)
        if marker(primary,w.scope)!=identity(v):
            raise LedgerError('mandatory witness enrollment required')
        source=db_identity(primary); config=config_locked(w,primary)
        with v._tx() as cur:
            current,pending,c,_=v._read(cur)
            if (current,pending,c)!=(p,None,config) or read_locked(v,cur) is not None:
                raise LedgerError('fresh exact database fence required')
            d=dict(scope=v.scope,epoch=1,status='active',source=source,target=None,
                   pin=[p.revision,p.digest],backup_sha=None)
            raw=canonical(d)
            cur.execute('INSERT INTO f75_witness.database_fence(scope,body,tag) VALUES(%s,%s,%s)',
                        (v.scope,raw,_tag(v,raw)))
    return d

def quarantine_transfer(data,v,target,store,ledger_key,public_key,reviewer_key,key,*,reviewed=False,_fault=None):
    from global_pin_witness_fixture import GlobalPinWitness
    from segmented_restore_fixture import QuarantinedTarget,audit_restored
    from segmented_fixture_ledger import GlobalPin
    if (reviewed is not True or type(v) is not GlobalPinWitness
            or type(target) is not QuarantinedTarget):
        raise LedgerError('explicit quarantined database transfer required')
    before=fence_view(v)
    if before is None or before['status']!='active':
        raise LedgerError('active source fence required')
    current,pending,config=v.evidence()
    if pending is not None: raise LedgerError('pending witness blocks database transfer')
    report=audit_restored(data,v,target,store,ledger_key,public_key,reviewer_key,key,reviewed=True)
    p=GlobalPin(report['revision'],report['digest'])
    if p!=current or report['unresolved'] or not report['quarantined']:
        raise LedgerError('unresolved operations or stale restore block transfer')
    with target.tx() as primary:
        dest=db_identity(primary)
        # Keep target stage locked and verify quarantine again. Target is
        # still inaccessible to application roles; admin is trusted.
        primary.execute('SELECT status,revision,pin,backup_sha FROM f75_restore.stage WHERE scope=%s FOR UPDATE',(v.scope,))
        if primary.fetchone()!=('verified',p.revision,p.digest,sha(data)) or dest==before['source']:
            raise LedgerError('exact distinct verified target required')
        with v._tx() as cur:
            a,b,c,_=v._read(cur)
            latest=read_locked(v,cur)
            if (a,b,c)!=(p,None,config) or latest!=before:
                raise LedgerError('database transfer witness changed')
            new=dict(before,epoch=before['epoch']+1,status='quarantined',target=dest,
                     pin=[p.revision,p.digest],backup_sha=sha(data))
            raw=canonical(new)
            cur.execute('UPDATE f75_witness.database_fence SET body=%s,tag=%s WHERE scope=%s AND tag=%s',
                        (raw,_tag(v,raw),v.scope,_tag(v,canonical(before))))
            if cur.rowcount!=1: raise LedgerError('database fence CAS failed')
            if _fault is not None: _fault('before_commit')
        if _fault is not None: _fault('after_commit')
    return dict(fence=new,authorized_to_activate=False,authorized_to_send=False)
