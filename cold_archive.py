"""F.7c.2.1 non-destructive authenticated cold archive, synthetic only.

Export exact encrypted event chain under head lock. Independent fixture
reviewer signs the byte digest and exact pin. Offline verification replays
all authenticated events; no network, deletion, pruning or send authority.
"""
import base64
import copy
import hashlib
import hmac
import json
from dataclasses import asdict,is_dataclass
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from delta_ledger import (Pin,GENESIS,LedgerError,canonical,sha,hex64,
                          MAX_EVENTS,MAX_EVENT_BYTES,MAX_TOTAL_BYTES,_fresh)
from parallel_manual_ledger import ParallelManualLedger

MAX_ARCHIVE_BYTES=96*1024*1024
DOMAIN='F.7c.2.1-cold-archive-v1'

def _binding(scope,pin,raw):
    return canonical([DOMAIN,scope,pin.revision,pin.digest,sha(raw),len(raw)])

def _state_tag(ledger,state):
    data=copy.deepcopy(state)
    if is_dataclass(data.get('attempt_state')):
        data['attempt_state']=asdict(data['attempt_state'])
    return hmac.new(ledger.key,b'archive-state-v1\0'+canonical(data),hashlib.sha256).hexdigest()

def _inventory(ledger,pin,state,total):
    active=state.get('attempt_state')
    unresolved=[]
    if state.get('bound_head') and state.get('settled') is None:
        unresolved.append('active_alert')
    if active and any(d.attempt.phase in ('intent','exposed','uncertain') for d in active.destinations):
        unresolved.append('unresolved_alert_attempt')
    if state.get('blocked'): unresolved.append('quarantine')
    if state.get('manual_active'): unresolved.append('active_manual_copy')
    if state.get('confirmation_active'): unresolved.append('active_confirmation')
    manual=state.get('manual_state',{}).get('manual',{}).get('records',{})
    if any(r['status'] in ('in_flight','uncertain') for r in manual.values()):
        unresolved.append('unresolved_manual_record')
    if any(r['phase'] in ('intent','exposed','unknown') for r in state.get('edits',{}).values()):
        unresolved.append('unresolved_optional_edit')
    if any(r['phase'] in ('intent','exposed','unknown') for r in state.get('confirmations',{}).values()):
        unresolved.append('unresolved_confirmation')
    return dict(revision=pin.revision,digest=pin.digest,encrypted_event_bytes=total,
                event_slots_remaining=MAX_EVENTS-pin.revision,
                event_bytes_remaining=MAX_TOTAL_BYTES-total,
                pending_alerts=len((state.get('fifo') or {}).get('items',[])),
                settled_alerts=len(state.get('history',{})),
                retained_quarantine=len(state.get('held',{})),
                manual_records=len(manual),submissions=len(state.get('submissions',{})),
                unresolved=unresolved,state_tag=_state_tag(ledger,state),
                authorized_to_delete=False,authorized_to_send=False)

def _guard(ledger,pin):
    if type(ledger) is not ParallelManualLedger or not isinstance(pin,Pin):
        raise LedgerError('exact synthetic archive scope and pin required')

def archive_inventory(ledger,pin):
    _guard(ledger,pin)
    with ledger._tx() as cur:
        state,total=ledger._replay(cur,pin)
        return _inventory(ledger,pin,state,total)

def export_archive(ledger,pin,reviewer,*,reviewed=False):
    _guard(ledger,pin)
    if (reviewed is not True or not isinstance(reviewer,Ed25519PrivateKey)
            or reviewer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=
               ledger.reviewer_key.public_bytes(Encoding.Raw,PublicFormat.Raw)):
        raise LedgerError('explicit independent fixture review required')
    with ledger._tx() as cur:
        state,total=ledger._replay(cur,pin)
        cur.execute('SELECT revision,previous,digest,blob FROM f63_candidate.event WHERE scope=%s ORDER BY revision',(ledger.scope,))
        rows=[[r,p,d,base64.b64encode(bytes(b)).decode('ascii')] for r,p,d,b in cur]
        if len(rows)!=pin.revision:
            raise LedgerError('archive event count mismatch')
        raw=canonical(dict(version=1,scope=ledger.scope,genesis=ledger._genesis_tag(),
                           revision=pin.revision,digest=pin.digest,events=rows))
        if len(raw)>MAX_ARCHIVE_BYTES:
            raise LedgerError('archive size bound exceeded')
        sig=reviewer.sign(_binding(ledger.scope,pin,raw)).hex()
        expected=_inventory(ledger,pin,state,total)
    # Verify independently of DB before returning bytes.
    if verify_archive(ledger,pin,raw,sig)!=expected:
        raise LedgerError('offline replay differs from pinned database')
    return raw,sig,expected

def verify_archive(ledger,pin,raw,signature):
    _guard(ledger,pin)
    try:
        if (type(raw) is not bytes or not 1<=len(raw)<=MAX_ARCHIVE_BYTES
                or type(signature) is not str or len(signature)!=128):
            raise LedgerError('invalid archive or signature bounds')
        ledger.reviewer_key.verify(bytes.fromhex(signature),_binding(ledger.scope,pin,raw))
        doc=json.loads(raw)
        if (canonical(doc)!=raw or set(doc)!={'version','scope','genesis','revision','digest','events'}
                or type(doc['version']) is not int or doc['version']!=1
                or doc['scope']!=ledger.scope or not hmac.compare_digest(doc['genesis'],ledger._genesis_tag())
                or Pin(doc['revision'],doc['digest'])!=pin
                or not isinstance(doc['events'],list) or len(doc['events'])!=pin.revision):
            raise LedgerError('archive header mismatch')
        state=_fresh(); prior=GENESIS; total=0
        for row in doc['events']:
            if not isinstance(row,list) or len(row)!=4: raise LedgerError('invalid archive row')
            rev,previous,digest,encoded=row
            if (type(rev) is not int or rev!=prior.revision+1 or previous!=prior.digest
                    or not hex64(digest) or type(encoded) is not str
                    or len(encoded)>4*((MAX_EVENT_BYTES+30)//3)):
                raise LedgerError('invalid archive sequence')
            blob=base64.b64decode(encoded,validate=True)
            total+=len(blob)
            if (base64.b64encode(blob).decode('ascii')!=encoded
                    or not 28<=len(blob)<=MAX_EVENT_BYTES+28
                    or total>MAX_TOTAL_BYTES or sha(blob)!=digest):
                raise LedgerError('archive ciphertext integrity or bounds failed')
            plain=AESGCM(ledger.key).decrypt(blob[:12],blob[12:],ledger._aad(rev,previous))
            event=json.loads(plain)
            if canonical(event)!=plain: raise LedgerError('noncanonical archived event')
            ledger._apply_event(state,event,prior)
            prior=Pin(rev,digest)
        if prior!=pin: raise LedgerError('incomplete archive')
        return _inventory(ledger,pin,state,total)
    except LedgerError:
        raise
    except Exception as exc:
        raise LedgerError('archive verification failed') from exc
