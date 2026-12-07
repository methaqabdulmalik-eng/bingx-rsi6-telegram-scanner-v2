"""F.7c.2.3a read-only encrypted replay checkpoint candidate.

A signed state snapshot anchors an authenticated suffix to an exact external
pin. The archived prefix is verified at creation, not during every suffix
read. No write path, event deletion, capacity reset or live authorization.
"""
from dataclasses import asdict,is_dataclass
import copy
import hashlib
import hmac
import json
import secrets
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from attempt_policy import Attempt
from attempt_replay import State,Destination
from delta_ledger import Pin,LedgerError,canonical,sha,hex64,integer,MAX_EVENT_BYTES,MAX_TOTAL_BYTES
from cold_archive import _guard,_inventory,_state_tag
from cold_archive_store import ColdArchiveStore

MAX_CHECKPOINT_BYTES=64*1024*1024
DOMAIN='F.7c.2.3a-replay-checkpoint-v1'

# The canonical JSON encoder sorts mapping keys. Manual confirmation selects
# the first eligible copy in insertion order, so preserve that order explicitly.
def _copy_order(state):
    return list(state.get('manual_copies',{}))

def _aad(ledger,pin):
    return canonical([DOMAIN,ledger.scope,ledger._genesis_tag(),pin.revision,pin.digest])

def _key(ledger):
    return hmac.new(ledger.key,b'F.7c.2.3a checkpoint encryption',hashlib.sha256).digest()

def _body(ledger,pin,blob):
    return canonical([DOMAIN,ledger.scope,pin.revision,pin.digest,sha(blob),len(blob)])

def _serialized(state):
    data=copy.deepcopy(state)
    if is_dataclass(data.get('attempt_state')):
        data['attempt_state']=asdict(data['attempt_state'])
    return data

def _restore(data):
    state=copy.deepcopy(data)
    s=state.get('attempt_state')
    if s is not None:
        d=[]
        for row in s['destinations']:
            row=dict(row)
            row['attempt']=Attempt(**row['attempt'])
            d.append(Destination(**row))
        state['attempt_state']=State(**{**s,'destinations':tuple(d)})
    return state

def create_checkpoint(ledger,pin,store,reviewer,*,reviewed=False):
    _guard(ledger,pin)
    if (reviewed is not True or type(store) is not ColdArchiveStore
            or not isinstance(reviewer,Ed25519PrivateKey)
            or reviewer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=
               ledger.reviewer_key.public_bytes(Encoding.Raw,PublicFormat.Raw)):
        raise LedgerError('explicit independent fixture checkpoint review required')
    archived=store.load(ledger,pin,reviewed=True)
    with ledger._tx() as cur:
        state,total=ledger._replay(cur,pin)
        current=_inventory(ledger,pin,state,total)
        if archived!=current:
            raise LedgerError('archive and database state mismatch')
        raw=canonical(dict(version=2,state=_serialized(state),total=total,
                           state_tag=current['state_tag'],copy_order=_copy_order(state)))
        if len(raw)>MAX_CHECKPOINT_BYTES-28:
            raise LedgerError('checkpoint capacity exceeded')
        nonce=secrets.token_bytes(12)
        blob=nonce+AESGCM(_key(ledger)).encrypt(nonce,raw,_aad(ledger,pin))
        sig=reviewer.sign(_body(ledger,pin,blob)).hex()
    restored,size=_open(ledger,pin,blob,sig)
    if (_inventory(ledger,pin,restored,size)!=current
            or _copy_order(restored)!=_copy_order(state)):
        raise LedgerError('checkpoint readback mismatch')
    return blob,sig

def _open(ledger,pin,blob,signature):
    _guard(ledger,pin)
    try:
        if (type(blob) is not bytes or not 28<len(blob)<=MAX_CHECKPOINT_BYTES
                or type(signature) is not str or len(signature)!=128):
            raise LedgerError('invalid checkpoint bounds')
        ledger.reviewer_key.verify(bytes.fromhex(signature),_body(ledger,pin,blob))
        raw=AESGCM(_key(ledger)).decrypt(blob[:12],blob[12:],_aad(ledger,pin))
        doc=json.loads(raw)
        if (canonical(doc)!=raw or set(doc)!={'version','state','total','state_tag','copy_order'}
                or type(doc['version']) is not int or doc['version']!=2
                or type(doc['state']) is not dict or not integer(doc['total'],0,MAX_TOTAL_BYTES)
                or not hex64(doc['state_tag'])):
            raise LedgerError('invalid checkpoint encoding')
        state=_restore(doc['state'])
        order=doc['copy_order']
        copies=state.get('manual_copies',{})
        if (type(order) is not list or any(not hex64(k) for k in order)
                or len(order)!=len(copies) or set(order)!=set(copies)):
            raise LedgerError('invalid manual copy order')
        if 'manual_copies' in state:
            state['manual_copies']={k:copies[k] for k in order}
        if _state_tag(ledger,state)!=doc['state_tag']:
            raise LedgerError('checkpoint state tag mismatch')
        return state,doc['total']
    except LedgerError:
        raise
    except Exception as exc:
        raise LedgerError('checkpoint authentication failed') from exc

def suffix_inventory(ledger,base,expected,blob,signature,*,reviewed=False):
    """Read-only prototype. Trusts signed checkpoint, not live prefix rows."""
    _guard(ledger,base)
    _guard(ledger,expected)
    if reviewed is not True or base.revision>expected.revision:
        raise LedgerError('explicit reviewed suffix and ordered pins required')
    with ledger._tx() as cur:
        state,total=replay_suffix(ledger,cur,base,expected,blob,signature)
        return _inventory(ledger,expected,state,total)


def replay_suffix(ledger,cur,base,expected,blob,signature):
    """Replay using caller's transaction and exact head lock; no fallback."""
    _guard(ledger,base)
    _guard(ledger,expected)
    if base.revision>expected.revision:
        raise LedgerError('checkpoint is newer than expected head')
    state,total=_open(ledger,base,blob,signature)
    prior=base
    cur.execute('SELECT revision,digest,genesis_tag FROM f63_candidate.head WHERE scope=%s FOR UPDATE',(ledger.scope,))
    row=cur.fetchone()
    if (row is None or Pin(row[0],row[1])!=expected
            or not hmac.compare_digest(row[2],ledger._genesis_tag())):
        raise LedgerError('exact current head required')
    cur.execute('SELECT revision,previous,digest,blob FROM f63_candidate.event WHERE scope=%s AND revision>%s ORDER BY revision',
                (ledger.scope,base.revision))
    for rev,previous,digest,data in cur:
        event_blob=bytes(data)
        total+=len(event_blob)
        if (rev!=prior.revision+1 or rev>expected.revision or previous!=prior.digest
                or not 28<=len(event_blob)<=MAX_EVENT_BYTES+28
                or total>MAX_TOTAL_BYTES or sha(event_blob)!=digest):
            raise LedgerError('suffix chain integrity or bounds failed')
        try:
            raw=AESGCM(ledger.key).decrypt(event_blob[:12],event_blob[12:],ledger._aad(rev,previous))
            event=json.loads(raw)
            if canonical(event)!=raw: raise LedgerError('noncanonical suffix event')
            ledger._apply_event(state,event,prior)
        except Exception as exc:
            raise LedgerError('suffix authentication/replay failed') from exc
        prior=Pin(rev,digest)
    if prior!=expected:
        raise LedgerError('incomplete authenticated suffix')
    return state,total
