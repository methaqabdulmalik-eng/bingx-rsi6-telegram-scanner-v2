"""F.7c.3.3 full retained history audit and opt-in proactive rotation.

No discovery of latest pin, automatic retry, remote durability, transport
or owner takeover. A controller reserves capacity for admission only;
other lifecycle commands need separately sized completion budgets.
"""
import hashlib
import hmac
import json
import threading
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import segmented_fixture_ledger as segment
from segmented_fixture_ledger import SegmentedFixtureLedger,GlobalPin,GLOBAL_LIMIT
from rotating_segment_ledger import RotatingSegmentLedger,DOMAIN,_new_digest,_restore_rotation,rotate
from replay_checkpoint import _open,_copy_order
from cold_archive import _inventory
from delta_ledger import LedgerError,canonical,sha,integer,MAX_EVENT_BYTES,MAX_EVENTS,MAX_TOTAL_BYTES

MAX_AUDIT_ROWS=100000
MAX_AUDIT_BYTES=256*1024*1024

def _audit_locked(w,cur,expected):
    # Caller holds the exact current head lock through _replay.
    current,active_bytes=w._replay(cur,expected)
    state,base_bytes=_open(w._reader,w._base,w._blob,w._signature)
    prior=GlobalPin(w._base.revision,w._base.digest)
    anchor=hmac.new(w.key,canonical(['F.7c.3.1 anchor',w.scope,w._base.revision,
                    w._base.digest,sha(w._blob),w._signature]),hashlib.sha256).hexdigest()
    key=hmac.new(w.key,b'F.7c.3.1 event encryption',hashlib.sha256).digest()
    cur.execute('SELECT count(*) FROM f73_fixture.event WHERE scope=%s',(w.scope,))
    events=cur.fetchone()[0]
    cur.execute('SELECT count(*) FROM f73_fixture.rotation WHERE scope=%s',(w.scope,))
    rotations=cur.fetchone()[0]
    if (events+rotations!=expected.revision-prior.revision
            or events+rotations>MAX_AUDIT_ROWS):
        raise LedgerError('historical count or audit capacity mismatch')
    # Audit one row per query to keep retained encrypted payloads bounded
    # in memory. SQL count includes unexpected rows outside the pinned range.
    closed=0; total=0; active_count=0; active_total=0; turns=0
    while prior!=expected:
        rev=prior.revision+1
        cur.execute('SELECT previous,digest,blob FROM f73_fixture.event WHERE scope=%s AND revision=%s',(w.scope,rev))
        e=cur.fetchone()
        cur.execute('SELECT digest,previous_revision,previous_digest,previous_anchor,blob,signature FROM f73_fixture.rotation WHERE scope=%s AND revision=%s',(w.scope,rev))
        r=cur.fetchone()
        if (e is None)==(r is None):
            raise LedgerError('missing or overlapping historical revision')
        if e is not None:
            previous,digest,data=e; blob=bytes(data)
            active_count+=1; active_total+=len(blob); total+=len(blob)
            if (previous!=prior.digest or sha(blob)!=digest
                    or not 28<=len(blob)<=MAX_EVENT_BYTES+28
                    or active_count>MAX_EVENTS or active_total>MAX_TOTAL_BYTES
                    or total>MAX_AUDIT_BYTES):
                raise LedgerError('historical event integrity or capacity failed')
            try:
                aad=canonical(['F.7c.3.1 event',w.scope,anchor,rev,previous])
                raw=AESGCM(key).decrypt(blob[:12],blob[12:],aad)
                event=json.loads(raw)
                if canonical(event)!=raw: raise LedgerError('noncanonical historical event')
                w._apply_event(state,event,prior)
            except Exception as exc:
                raise LedgerError('historical event replay failed') from exc
            prior=GlobalPin(rev,digest)
        else:
            digest,previous_revision,previous_digest,previous_anchor,data,sig=r
            blob=bytes(data); total+=len(blob)
            if (previous_revision!=prior.revision or previous_digest!=prior.digest
                    or previous_anchor!=anchor or not active_count
                    or total>MAX_AUDIT_BYTES or _new_digest(w,prior,anchor,blob,sig)!=digest):
                raise LedgerError('historical rotation link failed')
            restored=_restore_rotation(w,prior,anchor,blob,sig)
            if restored!=state or _copy_order(restored)!=_copy_order(state):
                raise LedgerError('historical checkpoint differs from replay')
            from retained_rotation_fixture import rotation_allowed
            if not rotation_allowed(w,prior,state,active_total):
                raise LedgerError('historical rotation carried unresolved operation')
            prior=GlobalPin(rev,digest)
            anchor=digest
            key=hmac.new(w.key,canonical([DOMAIN,'event',anchor]),hashlib.sha256).digest()
            closed+=active_count; active_count=0; active_total=0; turns+=1
        if prior.revision>expected.revision or (prior.revision==expected.revision and prior!=expected):
            raise LedgerError('historical head mismatch')
    if (anchor!=w._anchor or state!=current or _copy_order(state)!=_copy_order(current)
            or active_total!=active_bytes or closed+active_count!=events or turns!=rotations):
        raise LedgerError('historical and active replay differ')
    return dict(global_revision=expected.revision,rotations=turns,
                closed_events=closed,active_events=active_count,
                retained_encrypted_bytes=total,base_archive_ciphertext_bytes=base_bytes,
                authorized_to_send=False)

def audit_history(w,expected,*,reviewed=False):
    if (reviewed is not True or type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger)
            or type(expected) is not GlobalPin):
        raise LedgerError('explicit fixture history review required')
    archived=w._store.load(w._reader,w._base,reviewed=True)
    state,total=_open(w._reader,w._base,w._blob,w._signature)
    if archived!=_inventory(w._reader,w._base,state,total):
        raise LedgerError('base archive changed')
    with w._tx() as cur:
        return _audit_locked(w,cur,expected)

class AdmissionRotationController:
    """Proactive rotation before new admission, never replay an unknown result.

    Process-local lock; database pin CAS still fences other writers.
    Does not dispatch, advance, settle, renew or own a transport.
    """
    def __init__(self,w,expected,reviewer,admin_connect,reopen,*,reserve_events=2,
                 reserve_bytes=2*(MAX_EVENT_BYTES+28),reviewed=False):
        if (reviewed is not True or type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger)
                or type(expected) is not GlobalPin or not callable(reopen)
                or not callable(admin_connect) or not isinstance(reviewer,Ed25519PrivateKey)
                or reviewer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=
                   w.reviewer_key.public_bytes(Encoding.Raw,PublicFormat.Raw)
                or not integer(reserve_events,1,segment.SEGMENT_EVENTS-1)
                or not integer(reserve_bytes,MAX_EVENT_BYTES+28,segment.SEGMENT_BYTES-1)):
            raise LedgerError('explicit bounded admission rotation required')
        audit_history(w,expected,reviewed=True)
        self.w=w; self.pin=expected; self.reviewer=reviewer
        self.admin_connect=admin_connect; self.reopen=reopen
        self.reserve_events=reserve_events; self.reserve_bytes=reserve_bytes
        self.stopped=False; self._lock=threading.Lock()

    def admit(self,token,submission_id,snapshot,*,reviewed=False,_rotation_fault=None,_fault=None):
        if reviewed is not True: raise LedgerError('explicit synthetic admission required')
        with self._lock:
            if self.stopped: raise LedgerError('controller stopped; exact reviewed reopen required')
            try:
                view=self.w.segment_view(self.pin)
                # Existing idempotent submission must not cause a rotation.
                known=submission_id in self.w.fifo_view(self.pin)['submissions']
                if not known and (view['event_slots_remaining']<=self.reserve_events
                                  or view['event_bytes_remaining']<=self.reserve_bytes):
                    if not view['active_events']:
                        raise LedgerError('empty segment cannot satisfy reserved capacity')
                    new=rotate(self.w,self.pin,self.reviewer,self.admin_connect,
                               reviewed=True,_fault=_rotation_fault)
                    candidate=self.reopen(new)
                    if (type(candidate) is not RotatingSegmentLedger
                            or candidate.scope!=self.w.scope
                            or candidate._base!=self.w._base
                            or candidate._anchor!=new.digest
                            or candidate._rotation!=new):
                        raise LedgerError('exact rotated adapter required')
                    audit_history(candidate,new,reviewed=True)
                    self.w=candidate; self.pin=new
                p,e=self.w.admit(self.pin,token,submission_id,snapshot,
                                  reviewed=True,_fault=_fault)
                self.pin=p
                return p,e
            except BaseException:
                # Even a lost post-commit reply is not safe to retry here.
                self.stopped=True
                raise
