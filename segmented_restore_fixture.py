"""F.7c.5.4.1/2 import and exactly audit sealed history in a quarantined test DB.

Same-host local PostgreSQL fixture only. No production restore, ownership
transfer, source fencing or permission to resume writes. Target administrator
and connection factory are trusted. Never delete or replace existing rows.
"""
import json
import re
from contextlib import contextmanager
from delta_ledger import LedgerError,Pin,sha
from segmented_fixture_ledger import GlobalPin,SegmentedFixtureLedger
from rotating_segment_ledger import RotatingSegmentLedger
from segmented_backup_fixture import verify_backup,_open_bundle,_un64
from cold_archive_store import ColdArchiveStore,HEADER,MAGIC as ARCHIVE_MAGIC
from cold_archive import _inventory
from parallel_manual_ledger import ParallelManualLedger
from segment_history_fixture import _audit_locked
from global_pin_witness_fixture import GlobalPinWitness,config_locked
from mandatory_witness_fixture import identity,marker

ROLES=('f63_adapter','f63_outsider','f75_observer','f75_backup_writer')
TABLES=('f75_restore.stage','f63_candidate.head','f63_candidate.event',
        'f73_fixture.head','f73_fixture.event','f73_fixture.rotation',
        'f73_fixture.completion_guard','f73_fixture.lease_policy','f73_fixture.witness_required')

class QuarantinedTarget:
    def __init__(self,connect,name,*,synthetic_only=False):
        if (synthetic_only is not True or not callable(connect)
                or type(name) is not str or not re.fullmatch(r'f75_restore_[0-9a-f]{20}',name)):
            raise LedgerError('explicit fresh isolated restore database required')
        self.connect=connect; self.name=name

    def check(self,cur):
        cur.execute('SELECT current_database(),current_user,inet_server_addr() IS NULL')
        if cur.fetchone()!=(self.name,'postgres',True):
            raise LedgerError('wrong isolated restore database')
        for role in ROLES:
            cur.execute("SELECT has_database_privilege(%s,current_database(),'CONNECT')",(role,))
            if cur.fetchone()[0]: raise LedgerError('restore database must deny application connections')

    @contextmanager
    def tx(self):
        db=self.connect()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute("SET LOCAL synchronous_commit = on")
                    cur.execute("SET LOCAL lock_timeout = '3s'")
                    cur.execute("SET LOCAL statement_timeout = '10s'")
                    self.check(cur)
                    yield cur
        finally: db.close()

    def audit_connect(self):
        db=self.connect()
        try:
            with db.cursor() as cur: self.check(cur)
            db.rollback()
            return db
        except BaseException:
            db.close(); raise

def restore_backup(data,v,target,store,ledger_key,public_key,reviewer_key,key,*,reviewed=False,_fault=None):
    if (reviewed is not True or type(target) is not QuarantinedTarget
            or type(store) is not ColdArchiveStore or type(v) is not GlobalPinWitness
            or target.connect is v.connect):
        raise LedgerError('explicit quarantined restore review required')
    expected=verify_backup(data,v,ledger_key,public_key,reviewer_key,key,reviewed=True)
    p=GlobalPin(expected['revision'],expected['digest'])
    current,pending,config=v.evidence()
    if current!=p or pending is not None: raise LedgerError('restore witness changed')
    doc=_open_bundle(v.scope,p,data,reviewer_key,key)
    base=Pin(*doc['base']); blob=_un64(doc['checkpoint']); sig=doc['checkpoint_signature']
    archive=_un64(doc['archive'])
    if not archive.startswith(ARCHIVE_MAGIC): raise LedgerError('restore archive framing')
    reader=ParallelManualLedger(target.audit_connect,v.scope,ledger_key,public_key,reviewer_key,synthetic_only=True)
    # Filesystem publish may precede DB rollback; exact retry is safe and
    # does not remove an already verified immutable archive.
    store.save(reader,base,archive[HEADER:],archive[len(ARCHIVE_MAGIC):HEADER].hex(),reviewed=True)
    original=json.loads(archive[HEADER:])
    with target.tx() as cur:
        # Constant table identifiers; lock whole disposable target, not source.
        cur.execute('LOCK TABLE '+','.join(TABLES)+' IN ACCESS EXCLUSIVE MODE')
        for table in TABLES:
            cur.execute('SELECT EXISTS(SELECT 1 FROM '+table+')')
            if cur.fetchone()[0]: raise LedgerError('restore target is not empty; no overwrite')
        if v.evidence()!=(p,None,config): raise LedgerError('restore witness changed')
        cur.execute('INSERT INTO f63_candidate.head(scope,revision,digest,genesis_tag) VALUES(%s,%s,%s,%s)',
                    (v.scope,base.revision,base.digest,reader._genesis_tag()))
        for rev,previous,digest,b in original['events']:
            cur.execute('INSERT INTO f63_candidate.event(scope,revision,previous,digest,blob) VALUES(%s,%s,%s,%s,%s)',
                        (v.scope,rev,previous,digest,_un64(b)))
        cur.execute('INSERT INTO f73_fixture.head(scope,revision,digest,anchor) VALUES(%s,%s,%s,%s)',
                    (v.scope,p.revision,p.digest,doc['anchor']))
        for rev,prev,d,b in doc['events']:
            cur.execute('INSERT INTO f73_fixture.event(scope,revision,previous,digest,blob) VALUES(%s,%s,%s,%s,%s)',
                        (v.scope,rev,prev,d,_un64(b)))
        for rev,d,pr,pd,pa,b,s in doc['rotations']:
            cur.execute('INSERT INTO f73_fixture.rotation(scope,revision,digest,previous_revision,previous_digest,previous_anchor,blob,signature) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)',
                        (v.scope,rev,d,pr,pd,pa,_un64(b),s))
        cur.execute('INSERT INTO f73_fixture.completion_guard(scope) VALUES(%s)',(v.scope,))
        if doc['lease_policy'] is not None:
            cur.execute('INSERT INTO f73_fixture.lease_policy(scope,ttl,renew_before,exposure_min) VALUES(%s,%s,%s,%s)',
                        (v.scope,*doc['lease_policy']))
        cur.execute('INSERT INTO f73_fixture.witness_required(scope,binding) VALUES(%s,%s)',(v.scope,doc['binding']))
        cur.execute('INSERT INTO f75_restore.stage(scope,revision,pin,backup_sha,checkpoint,signature,status) VALUES(%s,%s,%s,%s,%s,%s,%s)',
                    (v.scope,p.revision,p.digest,sha(data),blob,sig,'staged'))
        if _fault is not None: _fault('before_commit',p)
        if v.evidence()!=(p,None,config): raise LedgerError('restore witness changed before commit')
    if _fault is not None: _fault('after_commit',p)
    return audit_restored(data,v,target,store,ledger_key,public_key,reviewer_key,key,reviewed=True)

def _exact_table(cur, table, columns, rows):
    """Compare all rows, including unexpected scopes, under target-wide locks."""
    cur.execute('SELECT count(*) FROM '+table)
    if cur.fetchone()[0]!=len(rows):
        raise LedgerError('restore exact row count mismatch: '+table)
    predicate=' AND '.join(col+'=%s' for col in columns)
    for row in rows:
        cur.execute('SELECT EXISTS(SELECT 1 FROM '+table+' WHERE '+predicate+')',row)
        if cur.fetchone()[0] is not True:
            raise LedgerError('restore exact row content mismatch: '+table)
    return len(rows)


def _exact_restored_rows(cur,scope,p,doc,original,base,genesis):
    # Identifiers are fixed source constants; values are SQL parameters.
    # The signed, independently replayed bundle bounds the expected row count
    # and payload size. No untrusted target ciphertext is loaded into memory.
    specs=(
        ('f63_candidate.head',('scope','revision','digest','genesis_tag'),
         [(scope,base.revision,base.digest,genesis)]),
        ('f63_candidate.event',('scope','revision','previous','digest','blob'),
         [(scope,r,prev,d,_un64(b)) for r,prev,d,b in original['events']]),
        ('f73_fixture.head',('scope','revision','digest','anchor'),
         [(scope,p.revision,p.digest,doc['anchor'])]),
        ('f73_fixture.event',('scope','revision','previous','digest','blob'),
         [(scope,r,prev,d,_un64(b)) for r,prev,d,b in doc['events']]),
        ('f73_fixture.rotation',('scope','revision','digest','previous_revision',
                                 'previous_digest','previous_anchor','blob','signature'),
         [(scope,r,d,pr,pd,pa,_un64(b),sig) for r,d,pr,pd,pa,b,sig in doc['rotations']]),
        ('f73_fixture.completion_guard',('scope',),[(scope,)]),
        ('f73_fixture.lease_policy',('scope','ttl','renew_before','exposure_min'),
         [] if doc['lease_policy'] is None else [(scope,*doc['lease_policy'])]),
        ('f73_fixture.witness_required',('scope','binding'),[(scope,doc['binding'])]),
        ('f75_restore.stage',('scope',),[(scope,)]),
    )
    return {table:_exact_table(cur,table,cols,rows) for table,cols,rows in specs}


def audit_restored(data,v,target,store,ledger_key,public_key,reviewer_key,key,*,reviewed=False):
    if reviewed is not True or type(target) is not QuarantinedTarget or type(store) is not ColdArchiveStore:
        raise LedgerError('explicit quarantined target audit required')
    expected=verify_backup(data,v,ledger_key,public_key,reviewer_key,key,reviewed=True)
    p=GlobalPin(expected['revision'],expected['digest'])
    current,pending,config=v.evidence()
    if current!=p or pending is not None: raise LedgerError('restore witness changed')
    doc=_open_bundle(v.scope,p,data,reviewer_key,key)
    base=Pin(*doc['base']); blob=_un64(doc['checkpoint']); sig=doc['checkpoint_signature']
    options=dict(base=base,store=store,blob=blob,signature=sig,reviewed=True,synthetic_only=True)
    args=(target.audit_connect,v.scope,ledger_key,public_key,reviewer_key)
    if doc['rotations']:
        last=doc['rotations'][-1]
        w=RotatingSegmentLedger(*args,rotation=GlobalPin(last[0],last[1]),expected=p,**options)
    else:
        w=SegmentedFixtureLedger(*args,**options)
    with w._tx() as cur:
        target.check(cur)
        # Same fixed table order as import. Prevent phantom rows and changes
        # in every restored table until the verification transaction commits.
        cur.execute('LOCK TABLE '+','.join(TABLES)+' IN SHARE ROW EXCLUSIVE MODE')
        # Preserve row lock order: stage, original base, current head.
        cur.execute('SELECT revision,pin,backup_sha,checkpoint,signature,status FROM f75_restore.stage WHERE scope=%s FOR UPDATE',(v.scope,))
        row=cur.fetchone()
        if (row is None or tuple(row[:3])!=(p.revision,p.digest,sha(data))
                or bytes(row[3])!=blob or row[4]!=sig or row[5] not in ('staged','verified')):
            raise LedgerError('restore staging identity mismatch')
        archive=_un64(doc['archive'])
        with store._directory() as fd:
            actual_archive=store._read(fd,store.name(w._reader,base))
        if actual_archive!=archive:
            raise LedgerError('restore exact archive bytes mismatch')
        exact_rows=_exact_restored_rows(cur,v.scope,p,doc,json.loads(archive[HEADER:]),
                                         base,w._reader._genesis_tag())
        original,size=w._reader._replay(cur,base)
        if w._store.load(w._reader,base,reviewed=True)!=_inventory(w._reader,base,original,size):
            raise LedgerError('restored original history mismatch')
        audit=_audit_locked(w,cur,p)
        state,total=w._replay(cur,p)
        inv=_inventory(w,p,state,total)
        if (any(expected[k]!=val for k,val in inv.items())
                or audit['rotations']!=expected['rotations']
                or audit['active_events']!=expected['active_events']
                or config_locked(w,cur)!=config or marker(cur,v.scope)!=identity(v)):
            raise LedgerError('restored history or configuration differs')
        if v.evidence()!=(p,None,config): raise LedgerError('restore witness changed during audit')
        cur.execute("UPDATE f75_restore.stage SET status='verified' WHERE scope=%s AND backup_sha=%s",(v.scope,sha(data)))
        if cur.rowcount!=1: raise LedgerError('restore audit CAS failed')
    if v.evidence()!=(p,None,config): raise LedgerError('restore witness advanced after audit')
    return dict(revision=p.revision,digest=p.digest,original_events=base.revision,
                segment_events=len(doc['events']),rotations=len(doc['rotations']),
                state_tag=inv['state_tag'],pending_alerts=inv['pending_alerts'],
                manual_records=inv['manual_records'],target=target.name,
                settled_alerts=inv['settled_alerts'],submissions=inv['submissions'],
                retained_quarantine=inv['retained_quarantine'],
                unresolved=inv['unresolved'],exact_rows=exact_rows,
                archive_sha=sha(archive),backup_sha=sha(data),
                verified=True,quarantined=True,authorized_to_send=False,
                authorized_to_activate=False)
