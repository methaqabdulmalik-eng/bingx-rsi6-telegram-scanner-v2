"""F.7c.3.2 explicit, repeatable synthetic segment rotation.

Retain every closed segment in PostgreSQL. Signed encrypted rotation
checkpoint advances the global pin and fences prior fixture adapters
through a changed head anchor. No automatic rollover, external durable
archive, owner renewal/takeover, or production transport.
"""
import hashlib
import hmac
import json
import secrets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import segmented_fixture_ledger as segment
from segmented_fixture_ledger import GlobalPin,SegmentedFixtureLedger,GLOBAL_LIMIT
from cold_archive import _inventory,_state_tag
from replay_checkpoint import _serialized,_restore,_copy_order,MAX_CHECKPOINT_BYTES
from delta_ledger import LedgerError,canonical,sha,integer,hex64,MAX_EVENT_BYTES

DOMAIN='F.7c.3.2 rotation-v1'

def _key(w):
    return hmac.new(w.key,b'F.7c.3.2 rotation checkpoint',hashlib.sha256).digest()

def _binding(w,old,anchor):
    return canonical([DOMAIN,w.scope,w._base.revision,w._base.digest,
                      old.revision,old.digest,anchor,old.revision+1])

def _signed(w,old,anchor,blob):
    return canonical([_binding(w,old,anchor).hex(),sha(blob),len(blob)])

def _new_digest(w,old,anchor,blob,signature):
    return sha(canonical([_signed(w,old,anchor,blob).hex(),signature]))

def _restore_rotation(w,old,anchor,blob,signature):
    try:
        if (type(old) is not GlobalPin or old.revision>=GLOBAL_LIMIT
                or not hex64(anchor) or type(blob) is not bytes
                or not 28<len(blob)<=MAX_CHECKPOINT_BYTES
                or type(signature) is not str or len(signature)!=128):
            raise LedgerError('rotation bounds failed')
        w.reviewer_key.verify(bytes.fromhex(signature),_signed(w,old,anchor,blob))
        raw=AESGCM(_key(w)).decrypt(blob[:12],blob[12:],_binding(w,old,anchor))
        doc=json.loads(raw)
        if (canonical(doc)!=raw or set(doc)!={'state','state_tag','copy_order'}
                or type(doc['state']) is not dict or not hex64(doc['state_tag'])):
            raise LedgerError('rotation checkpoint encoding failed')
        state=_restore(doc['state'])
        copies=state.get('manual_copies',{})
        order=doc['copy_order']
        if (type(order) is not list or any(not hex64(k) for k in order)
                or len(order)!=len(copies) or set(order)!=set(copies)):
            raise LedgerError('rotation copy order invalid')
        if 'manual_copies' in state:
            state['manual_copies']={k:copies[k] for k in order}
        if _state_tag(w,state)!=doc['state_tag']:
            raise LedgerError('rotation state tag mismatch')
        return state
    except LedgerError: raise
    except Exception as exc: raise LedgerError('rotation authentication failed') from exc

def _read_marker(cur,w,pin):
    cur.execute('SELECT previous_revision,previous_digest,previous_anchor,blob,signature FROM f73_fixture.rotation WHERE scope=%s AND revision=%s AND digest=%s',
                (w.scope,pin.revision,pin.digest))
    row=cur.fetchone()
    if row is None: raise LedgerError('exact rotation marker missing')
    rev,digest,anchor,b,s=row
    old=GlobalPin(rev,digest); blob=bytes(b)
    if old.revision+1!=pin.revision or _new_digest(w,old,anchor,blob,s)!=pin.digest:
        raise LedgerError('rotation digest mismatch')
    return _restore_rotation(w,old,anchor,blob,s)

def rotate(w,expected,reviewer,admin_connect,*,reviewed=False,_fault=None):
    if (type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger)
            or reviewed is not True or type(expected) is not GlobalPin
            or not callable(admin_connect) or not isinstance(reviewer,Ed25519PrivateKey)
            or reviewer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=
               w.reviewer_key.public_bytes(Encoding.Raw,PublicFormat.Raw)):
        raise LedgerError('explicit independent fixture rotation review required')
    if expected.revision>=GLOBAL_LIMIT or expected.revision<=w._active_revision():
        raise LedgerError('nonempty segment and revision capacity required')
    w._store.load(w._reader,w._base,reviewed=True)
    with w._tx(admin_connect) as cur:
        # Full historical verification shares the same locked transaction.
        from segment_history_fixture import _audit_locked
        _audit_locked(w,cur,expected)
        state,total=w._replay(cur,expected)
        from mandatory_witness_fixture import require_locked,prepare_locked,confirm_rotation
        witness=require_locked(w,cur,expected)
        if witness is not None and not callable(getattr(w,'_witness_reopen',None)):
            raise LedgerError('exact witness rotation reopen required')
        from retained_rotation_fixture import rotation_allowed
        if not rotation_allowed(w,expected,state,total):
            raise LedgerError('unresolved operations block rotation')
        raw=canonical(dict(state=_serialized(state),state_tag=_state_tag(w,state),
                           copy_order=_copy_order(state)))
        if len(raw)>MAX_CHECKPOINT_BYTES-28:
            raise LedgerError('rotation checkpoint capacity exhausted')
        nonce=secrets.token_bytes(12)
        blob=nonce+AESGCM(_key(w)).encrypt(nonce,raw,_binding(w,expected,w._anchor))
        sig=reviewer.sign(_signed(w,expected,w._anchor,blob)).hex()
        pin=GlobalPin(expected.revision+1,_new_digest(w,expected,w._anchor,blob,sig))
        cur.execute('INSERT INTO f73_fixture.rotation(scope,revision,digest,previous_revision,previous_digest,previous_anchor,blob,signature) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)',
                    (w.scope,pin.revision,pin.digest,expected.revision,expected.digest,w._anchor,blob,sig))
        cur.execute('UPDATE f73_fixture.head SET revision=%s,digest=%s,anchor=%s WHERE scope=%s AND revision=%s AND digest=%s AND anchor=%s',
                    (pin.revision,pin.digest,pin.digest,w.scope,expected.revision,expected.digest,w._anchor))
        if cur.rowcount!=1: raise LedgerError('rotation CAS failed')
        restored=_read_marker(cur,w,pin)
        if restored!=state or _copy_order(restored)!=_copy_order(state):
            raise LedgerError('rotation readback differs')
        prepare_locked(w,cur,witness,expected,pin)
        if _fault is not None: _fault('before_commit',pin)
    if _fault is not None: _fault('after_commit',pin)
    confirm_rotation(w,witness,pin)
    return pin

class RotatingSegmentLedger(SegmentedFixtureLedger):
    def __init__(self,*args,rotation,expected,**kw):
        super().__init__(*args,**kw)
        if (type(rotation) is not GlobalPin or type(expected) is not GlobalPin
                or not self._base.revision<rotation.revision<=expected.revision):
            raise LedgerError('exact external rotation and head pins required')
        self._rotation=rotation
        self._anchor=rotation.digest
        self._segment_key=hmac.new(self.key,canonical([DOMAIN,'event',self._anchor]),hashlib.sha256).digest()
        with self._tx() as cur: self._replay(cur,expected)

    def bootstrap(self,admin_connect):
        raise LedgerError('rotated ledger cannot bootstrap')

    def _active_revision(self):
        return self._rotation.revision

    def _replay(self,cur,expected):
        if type(expected) is not GlobalPin or expected.revision<self._active_revision():
            raise LedgerError('exact current global pin required')
        cur.execute('SELECT revision,digest,anchor FROM f73_fixture.head WHERE scope=%s FOR UPDATE',(self.scope,))
        row=cur.fetchone()
        if row is None or GlobalPin(row[0],row[1])!=expected or row[2]!=self._anchor:
            raise LedgerError('rotated head or anchor mismatch')
        state=_read_marker(cur,self,self._rotation)
        prior=self._rotation; total=0
        cur.execute('SELECT revision,previous,digest,blob FROM f73_fixture.event WHERE scope=%s AND revision>%s ORDER BY revision',
                    (self.scope,prior.revision))
        for rev,previous,digest,data in cur:
            blob=bytes(data); total+=len(blob)
            if (rev!=prior.revision+1 or rev>expected.revision or previous!=prior.digest
                    or rev-self._active_revision()>segment.SEGMENT_EVENTS
                    or not 28<=len(blob)<=MAX_EVENT_BYTES+28 or total>segment.SEGMENT_BYTES
                    or sha(blob)!=digest):
                raise LedgerError('rotated suffix integrity or bounds failed')
            try:
                raw=AESGCM(self._segment_key).decrypt(blob[:12],blob[12:],self._segment_aad(rev,previous))
                event=json.loads(raw)
                if canonical(event)!=raw: raise LedgerError('noncanonical rotated event')
                self._apply_event(state,event,prior)
            except Exception as exc: raise LedgerError('rotated suffix replay failed') from exc
            prior=GlobalPin(rev,digest)
        if prior!=expected: raise LedgerError('incomplete rotated suffix')
        return state,total
