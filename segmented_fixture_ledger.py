"""F.7c.3.1 isolated segmented continuation, not a live migration.

New SQL namespace and monotonic global pins. The old source is NOT fenced;
only a disposable synthetic fork is allowed. No transport authorization,
automatic rollover, deletion or external witness. Old checkpoint retained.
"""
from dataclasses import dataclass
import copy
import hashlib
import hmac
import json
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from parallel_manual_ledger import ParallelManualLedger
from cold_archive import _inventory
from cold_archive_store import ColdArchiveStore
from replay_checkpoint import _open,_copy_order
from delta_ledger import Pin,LedgerError,canonical,sha,integer,hex64,MAX_EVENTS,MAX_TOTAL_BYTES,MAX_EVENT_BYTES,MAX_TTL_MS

GLOBAL_LIMIT=2**63-1
SEGMENT_EVENTS=MAX_EVENTS
SEGMENT_BYTES=MAX_TOTAL_BYTES

@dataclass(frozen=True)
class GlobalPin:
    revision:int
    digest:str
    def __post_init__(self):
        if not integer(self.revision,1,GLOBAL_LIMIT) or not hex64(self.digest):
            raise LedgerError('invalid global pin')

class SegmentedFixtureLedger(ParallelManualLedger):
    def __init__(self,connect,scope,key,public_key,reviewer_key,*,base,store,
                 blob,signature,reviewed=False,synthetic_only=False):
        if (reviewed is not True or synthetic_only is not True
                or not isinstance(base,Pin) or not base.revision
                or not scope.startswith('fixture/') or type(store) is not ColdArchiveStore):
            raise LedgerError('explicit synthetic segment binding required')
        super().__init__(connect,scope,key,public_key,reviewer_key,synthetic_only=True)
        self._reader=ParallelManualLedger(connect,scope,key,public_key,reviewer_key,synthetic_only=True)
        self._base=base
        self._store=store
        self._blob=blob
        self._signature=signature
        archived=store.load(self._reader,base,reviewed=True)
        state,total=_open(self._reader,base,blob,signature)
        if archived!=_inventory(self._reader,base,state,total):
            raise LedgerError('base archive differs from checkpoint')
        if (archived['unresolved'] or archived['pending_alerts']
                or any(r['status'] not in ('acknowledged','failed')
                       for r in state['manual_state']['manual']['records'].values())):
            raise LedgerError('quiescent base required')
        self._anchor=hmac.new(self.key,canonical(['F.7c.3.1 anchor',scope,base.revision,
                          base.digest,sha(blob),signature]),hashlib.sha256).hexdigest()
        self._segment_key=hmac.new(self.key,b'F.7c.3.1 event encryption',hashlib.sha256).digest()

    def _apply_event(self,state,event,previous):
        if event.get('action')=='review_uncertainty_retention':
            from uncertainty_disposition_fixture import apply_retention
            return apply_retention(self,state,event,previous)
        if event.get('action')=='enable_retained_rotation':
            if type(previous) is not GlobalPin or event.get('kind')!='checkpoint':
                raise LedgerError('exact retained-evidence policy event required')
            from retained_rotation_fixture import apply_policy
            return apply_policy(self,state,event,previous)
        if event.get('action') in ('register_segment_owner','replace_segment_owner','recover_segment_owner'):
            if type(previous) is not GlobalPin or event.get('kind')!='checkpoint':
                raise LedgerError('exact segmented ownership event required')
            from segment_owner_fixture import apply_owner_event
            return apply_owner_event(self,state,event,previous)
        if event.get('action')=='renew_segment_owner':
            if type(previous) is not GlobalPin or event.get('kind')!='checkpoint':
                raise LedgerError('exact segmented renewal event required')
            from segment_lease_fixture import apply_renewal
            return apply_renewal(self,state,event)
        return super()._apply_event(state,event,previous)

    def renew(self,expected,token,ttl,*,reviewed=False,_fault=None):
        if reviewed is not True:
            raise LedgerError('explicit synthetic renewal required')
        from segment_lease_fixture import renewal_command
        return self.append(expected,renewal_command(self,expected,token,ttl),_fault=_fault)

    def _active_revision(self):
        return self._base.revision

    def _segment_aad(self,rev,previous):
        return canonical(['F.7c.3.1 event',self.scope,self._anchor,rev,previous])

    def bootstrap(self,admin_connect):
        """Explicit isolated fork. Does not authorize or fence source."""
        if not callable(admin_connect): raise LedgerError('fixture admin required')
        with self._reader._tx(admin_connect) as cur:
            full,total=self._reader._replay(cur,self._base)
            restored,size=_open(self._reader,self._base,self._blob,self._signature)
            if (full!=restored or total!=size or _copy_order(full)!=_copy_order(restored)):
                raise LedgerError('base full replay differs')
            cur.execute('INSERT INTO f73_fixture.head(scope,revision,digest,anchor) VALUES(%s,%s,%s,%s)',
                        (self.scope,self._base.revision,self._base.digest,self._anchor))
        return GlobalPin(self._base.revision,self._base.digest)

    def _replay(self,cur,expected):
        if type(expected) is not GlobalPin or expected.revision<self._base.revision:
            raise LedgerError('exact external global pin required')
        cur.execute('SELECT revision,digest,anchor FROM f73_fixture.head WHERE scope=%s FOR UPDATE',(self.scope,))
        row=cur.fetchone()
        if (row is None or GlobalPin(row[0],row[1])!=expected
                or not hmac.compare_digest(row[2],self._anchor)):
            raise LedgerError('global head or anchor mismatch')
        state,_=_open(self._reader,self._base,self._blob,self._signature)
        prior=GlobalPin(self._base.revision,self._base.digest)
        total=0
        cur.execute('SELECT revision,previous,digest,blob FROM f73_fixture.event WHERE scope=%s ORDER BY revision',(self.scope,))
        for rev,previous,digest,data in cur:
            blob=bytes(data)
            total+=len(blob)
            if (rev!=prior.revision+1 or rev>expected.revision or previous!=prior.digest
                    or rev-self._active_revision()>SEGMENT_EVENTS
                    or not 28<=len(blob)<=MAX_EVENT_BYTES+28 or total>SEGMENT_BYTES
                    or sha(blob)!=digest):
                raise LedgerError('segment chain integrity or capacity failed')
            try:
                raw=AESGCM(self._segment_key).decrypt(blob[:12],blob[12:],self._segment_aad(rev,previous))
                event=json.loads(raw)
                if canonical(event)!=raw: raise LedgerError('noncanonical event')
                self._apply_event(state,event,prior)
            except Exception as exc:
                raise LedgerError('segment authentication/replay failed') from exc
            prior=GlobalPin(rev,digest)
        if prior!=expected: raise LedgerError('incomplete segment')
        return state,total

    def _append_atomic(self,expected,command,*,_fault=None,_extra=None):
        if _extra is not None or type(command) is not dict or 'at' in command:
            raise LedgerError('exact provider-clock command required')
        try: command=json.loads(canonical(command))
        except Exception as exc: raise LedgerError('invalid command') from exc
        with self._tx() as cur:
            state,total=self._replay(cur,expected)
            from mandatory_witness_fixture import require_locked,prepare_locked
            witness=require_locked(self,cur,expected,command)
            at=self._now(cur)
            previous_expiry=state['expiry']
            event={**command,'at':at}
            if event.get('kind')!='checkpoint':
                raise LedgerError('no new owner, reset or lease changes in this fixture')
            from lease_boundary_fixture import policy,event_margin,enforce_margin
            margin=event_margin(event,policy(cur,self.scope))
            before=copy.deepcopy(state)
            self._apply_event(state,event,expected)
            enforce_margin(previous_expiry,at,margin)
            rev=expected.revision+1
            if rev>GLOBAL_LIMIT or rev-self._active_revision()>SEGMENT_EVENTS:
                raise LedgerError('segment event capacity exhausted')
            raw=canonical(event)
            if len(raw)>MAX_EVENT_BYTES or total+len(raw)+28>SEGMENT_BYTES:
                raise LedgerError('segment byte capacity exhausted')
            from completion_capacity_fixture import enforce
            enforce(cur,self,before,event,state,SEGMENT_EVENTS-(rev-self._active_revision()),
                    SEGMENT_BYTES-total-len(raw)-28)
            nonce=secrets.token_bytes(12)
            blob=nonce+AESGCM(self._segment_key).encrypt(nonce,raw,self._segment_aad(rev,expected.digest))
            pin=GlobalPin(rev,sha(blob))
            cur.execute('INSERT INTO f73_fixture.event(scope,revision,previous,digest,blob) VALUES(%s,%s,%s,%s,%s)',
                        (self.scope,rev,expected.digest,pin.digest,blob))
            cur.execute('UPDATE f73_fixture.head SET revision=%s,digest=%s WHERE scope=%s AND revision=%s AND digest=%s',
                        (rev,pin.digest,self.scope,expected.revision,expected.digest))
            if cur.rowcount!=1: raise LedgerError('CAS not confirmed')
            prepare_locked(self,cur,witness,expected,pin,command)
            if witness is not None and _fault is not None: _fault('before_commit',pin)
            now=self._now(cur)
            if not integer(now,at,GLOBAL_LIMIT-MAX_TTL_MS):
                raise LedgerError('clock changed before commit')
            if event.get('action') in ('replace_segment_owner','recover_segment_owner'):
                if now<previous_expiry or now>=state['expiry']:
                    raise LedgerError('replacement lease changed before commit')
            elif now>=previous_expiry:
                raise LedgerError('clock or lease changed before commit')
            if witness is not None and margin and previous_expiry-now<margin:
                # Pending witness is durable: never treat this as a retryable
                # precommit deferral, even though the primary rolled back.
                raise LedgerError('prepared witness; lease margin lost before commit')
            enforce_margin(previous_expiry,now,margin)
            if witness is None and _fault is not None: _fault('before_commit',pin)
        if _fault is not None: _fault('after_commit',pin)
        if witness is not None: witness.confirm(self,pin,reviewed=True)
        return pin

    def segment_view(self,expected):
        with self._tx() as cur:
            state,total=self._replay(cur,expected)
            return dict(global_revision=expected.revision,base_revision=self._active_revision(),
                        active_events=expected.revision-self._active_revision(),
                        active_ciphertext_bytes=total,
                        event_slots_remaining=SEGMENT_EVENTS-(expected.revision-self._active_revision()),
                        event_bytes_remaining=SEGMENT_BYTES-total,
                        archived_receipts=len(state.get('history',{})),
                        authorized_to_send=False)
