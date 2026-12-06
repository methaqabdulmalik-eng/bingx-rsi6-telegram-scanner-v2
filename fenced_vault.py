"""F.3 offline transactional ownership and durable transport evidence.

Reference only: SQLite on one trusted host, no network/provider/production wiring.
An expired owner is NEVER replaced automatically. Telegram cannot enforce fences.
"""
import base64
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import tempfile
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cloud_continuity import MARKER, STARTED, COMPLETION
from disaster_recovery import Receipt, VaultError
from session_state import NAMES, MAX_BYTES, seal, restore
from state_store import canonical, digest, latest, session_lock

MAX_RETRY_ATTEMPTS = 4
MAX_JOURNAL = 4096  # reference bound; no eviction
MAX_PAYLOAD = 32768
MAX_HEAD = 64 * 1024 * 1024
METHODS = ('sendMessage', 'copyMessage', 'copyMessages', 'editMessageText')


@dataclass(frozen=True)
class Lease:
    epoch: int
    token: str


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _verified_checkpoints(root):
    """Use the exact same verified reads for anchors and logical evidence."""
    result, checkpoints = {}, {}
    for name in NAMES[::2]:
        gen, state, repair = latest(root/name)
        if gen <= 0 or repair or not (root/(name+'.bak')).is_file():
            raise VaultError('Incomplete checkpoint pair')
        result[name] = [gen, digest(gen, state)]
        checkpoints[name] = state
    return result, checkpoints


def _anchors(root):
    return _verified_checkpoints(root)[0]


def _progress(current, previous):
    for name, (gen, sha) in current.items():
        old_gen, old_sha = previous[name]
        if gen < old_gen or (gen == old_gen and sha != old_sha):
            raise VaultError('Checkpoint rollback or divergence')


def _payload(method, payload):
    if method not in METHODS or not isinstance(payload, dict) or 'chat_id' not in payload:
        raise VaultError('Unsupported transport intent')
    allowed = {'sendMessage': {'chat_id','text','parse_mode'}, 'copyMessage': {'chat_id','from_chat_id','message_id'}, 'copyMessages': {'chat_id','from_chat_id','message_ids'}, 'editMessageText': {'chat_id','message_id','text','parse_mode'}}[method]
    if set(payload) - allowed or ('parse_mode' in payload and payload['parse_mode'] not in ('HTML','Markdown','MarkdownV2')):
        raise VaultError('Unsupported transport fields')
    chat = payload['chat_id']
    if type(chat) not in (int, str) or not str(chat) or len(str(chat)) > 128:
        raise VaultError('Invalid destination')
    if method in ('copyMessage','copyMessages'):
        if type(payload.get('from_chat_id')) not in (int, str) or not str(payload['from_chat_id']):
            raise VaultError('Invalid source')
        ids = [payload.get('message_id')] if method == 'copyMessage' else payload.get('message_ids')
        if not isinstance(ids, list) or not 1 <= len(ids) <= 100 or any(type(i) is not int or i <= 0 for i in ids) or len(set(ids)) != len(ids):
            raise VaultError('Invalid copy batch')
    elif not isinstance(payload.get('text'), str) or not payload['text']:
        raise VaultError('Invalid message text')
    if method == 'editMessageText' and (type(payload.get('message_id')) is not int or payload['message_id'] <= 0):
        raise VaultError('Invalid edit target')
    encoded = canonical(payload)
    if len(encoded) > MAX_PAYLOAD:
        raise VaultError('Intent too large')
    return json.loads(encoded)


def _receipts(method, payload, result):
    rows = result if method == 'copyMessages' else [result]
    count = len(payload['message_ids']) if method == 'copyMessages' else 1
    if not isinstance(rows, list) or len(rows) != count:
        raise VaultError('Unconfirmed transport result')
    ids = [r.get('message_id') if isinstance(r, dict) else None for r in rows]
    if any(type(i) is not int or i <= 0 for i in ids) or len(set(ids)) != count:
        raise VaultError('Unconfirmed transport receipts')
    if method == 'editMessageText' and ids != [payload['message_id']]:
        raise VaultError('Edit receipt target mismatch')
    return ids


class FencedVault:
    """Single encrypted head: ownership, journal and checkpoint in one transaction.

    Uses a store clock shared by the local test host. Production requires an
    authoritative provider clock, authenticated server operations and pinned head.
    No migration from ReferenceVault or automatic recovery of abandoned owner.
    """
    def __init__(self, path, scope, key, *, clock=None, compact_head=False):
        self.path = Path(path).absolute()
        if not isinstance(scope, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', scope):
            raise VaultError('Invalid scope')
        if not isinstance(key, bytes) or len(key) != 32:
            raise VaultError('Invalid key')
        if type(compact_head) is not bool:
            raise VaultError('Invalid compact head option')
        self.compact_head = compact_head
        self.scope = scope
        self.key = hmac.new(key, b'F.3 ownership\0'+scope.encode('ascii'), hashlib.sha256).digest()
        self.snapshot_key = hmac.new(self.key, b'checkpoint', hashlib.sha256).digest()
        self.clock = clock or (lambda: time.time_ns()//1_000_000)
        self._safe()

    def _safe(self):
        info = self.path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:
            raise VaultError('Unsafe reference store')

    def _outside(self, root):
        root = Path(root).resolve()
        if self.path.resolve().is_relative_to(root):
            raise VaultError('Store inside runner')
        return root

    def _now(self, head=None):
        n = self.clock()
        if type(n) is not int or not 0 <= n < 2**63-3600000 or (head is not None and n < head['clock']):
            raise VaultError('Store clock invalid or regressed')
        return n

    def _aad(self, rev):
        return f'F.3/{self.scope}/{rev}'.encode('ascii')

    def _encode(self, head, rev):
        from head_codec import pack
        data = pack(canonical(head), MAX_HEAD, compact=self.compact_head)
        nonce = secrets.token_bytes(12)
        return nonce + AESGCM(self.key).encrypt(nonce, data, self._aad(rev))

    @contextmanager
    def _tx(self):
        self._safe()
        db = sqlite3.connect(self.path.as_uri()+'?mode=rw', uri=True, isolation_level=None, timeout=5)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        finally:
            db.close()  # rollback uncommitted writes

    def _read(self, db):
        rows = db.execute('SELECT revision, sha, blob FROM fenced_head').fetchall()
        if len(rows) != 1:
            raise VaultError('Missing or ambiguous head')
        rev, sha, blob = rows[0]
        receipt = Receipt(rev, sha)
        if not isinstance(blob, bytes) or not 28 <= len(blob) <= MAX_HEAD+28 or _sha(blob) != sha:
            raise VaultError('Head digest mismatch')
        from head_codec import unpack
        # Authenticate before any decompression, with a strict decoded-size cap.
        head = json.loads(unpack(AESGCM(self.key).decrypt(blob[:12], blob[12:], self._aad(rev)), MAX_HEAD))
        if head.get('version') != 1 or head.get('scope') != self.scope:
            raise VaultError('Head schema mismatch')
        return receipt, head

    def _write(self, db, receipt, head, *, valid_until=None):
        head['clock'] = self._now(head)
        rev = receipt.revision+1
        blob = self._encode(head, rev)
        new = Receipt(rev, _sha(blob))
        # Encoding a large head may consume the remaining lease. Refuse to
        # renew/release/authorize on an expired lease before publishing the row.
        if valid_until is not None and self._now(head) >= valid_until:
            raise VaultError('Ownership expired during transaction')
        cur = db.execute('UPDATE fenced_head SET revision=?,sha=?,blob=? WHERE id=1 AND revision=? AND sha=?', (rev,new.sha256,blob,receipt.revision,receipt.sha256))
        if cur.rowcount != 1:
            raise VaultError('CAS not confirmed')
        if valid_until is not None and self._now(head) >= valid_until:
            raise VaultError('Ownership expired during transaction')
        return new

    @classmethod
    def create(cls, path, scope, key, root, *, clock=None, compact_head=False):
        root = Path(root).resolve(); path = Path(path).absolute()
        if path.resolve().is_relative_to(root):
            raise VaultError('Store inside runner')
        with session_lock(root/'.scanner-session.lock'):
            fd = os.open(path, os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW, 0o600)
            os.close(fd)
            store = cls(path,scope,key,clock=clock,compact_head=compact_head)
            snapshot = seal(root,store.snapshot_key,scope+'/f3',1)
            head = dict(version=1,scope=scope,epoch=0,owner=None,clock=store._now(),snapshot_revision=1,
                        snapshot=base64.b64encode(snapshot).decode('ascii'), anchors=_anchors(root),journal={})
            blob = store._encode(head,1); receipt = Receipt(1,_sha(blob))
            with store._tx() as db:
                db.execute('CREATE TABLE fenced_head (id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL,sha TEXT NOT NULL,blob BLOB NOT NULL)')
                db.execute('INSERT INTO fenced_head VALUES(1,?,?,?)',(1,receipt.sha256,blob))
        return store,receipt

    def inspect(self, expected=None):
        """Authenticated evidence, never authorization; pin receipt independently."""
        with self._tx() as db:
            receipt, head = self._read(db)
            if expected is not None and receipt != expected:
                raise VaultError('Pinned head mismatch')
            # Do not reveal the ownership secret or encrypted checkpoint body.
            owner = head['owner']
            return receipt, dict(epoch=head['epoch'], owned=owner is not None,
                                 expires_at=owner['expires_at'] if owner else None,
                                 journal=head['journal'])

    def _owner(self, head, lease, *, active=True):
        owner = head['owner']
        if not isinstance(lease, Lease) or owner is None or lease.epoch != head['epoch'] or not isinstance(lease.token,str) or not hmac.compare_digest(lease.token,owner['token']):
            raise VaultError('Ownership rejected')
        now = self._now(head)
        if active and now >= owner['expires_at']:
            raise VaultError('Ownership expired; no automatic takeover')
        return now

    def claim(self, root, expected, *, ttl_ms=60000):
        if not isinstance(expected, Receipt) or type(ttl_ms) is not int or not 1000 <= ttl_ms <= 3600000:
            raise VaultError('Pinned receipt and bounded TTL required')
        root = self._outside(root)
        with session_lock(root/'.scanner-session.lock'):
            if any((root/n).exists() or (root/n).is_symlink() for n in (*NAMES,MARKER,STARTED,COMPLETION,'state.enc')):
                raise VaultError('Nonempty recovery target')
            with self._tx() as db:
                old, head = self._read(db)
                if old != expected or head['owner'] is not None:
                    raise VaultError('Stale head or unresolved owner; takeover forbidden')
                if any(r['status'] not in ('acknowledged','retired_rejection') for r in head['journal'].values()):
                    raise VaultError('Unresolved transport evidence')
                now = self._now(head)
                head['epoch'] += 1
                lease = Lease(head['epoch'],secrets.token_hex(32))
                head['owner'] = dict(token=lease.token,expires_at=now+ttl_ms,root=str(root))
                receipt = self._write(db,old,head)
            # Ownership is durable BEFORE local restoration. Lost response or
            # failed restore leaves the owner held, never opens another session.
            restore(root,base64.b64decode(head['snapshot'],validate=True),self.snapshot_key,self.scope+'/f3',head['snapshot_revision'])
            if _anchors(root) != head['anchors']:
                raise VaultError('Restored anchors mismatch')
            return lease,receipt

    def renew(self, lease, *, ttl_ms=60000):
        if type(ttl_ms) is not int or not 1000 <= ttl_ms <= 3600000:
            raise VaultError('Invalid TTL')
        with self._tx() as db:
            old,head = self._read(db)
            now = self._owner(head,lease)
            old_expiry = head['owner']['expires_at']
            head['owner']['expires_at'] = now+ttl_ms
            return self._write(db,old,head,valid_until=min(old_expiry,now+ttl_ms))

    def begin(self, lease, operation, method, payload):
        if not isinstance(operation,str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}',operation):
            raise VaultError('Invalid operation identifier')
        payload = _payload(method,payload)
        with self._tx() as db:
            old,head = self._read(db)
            self._owner(head,lease)
            if 'alert_capacity' in head['owner']:
                raise VaultError('Legacy operation forbidden in protected capacity mode')
            if any(row.get('identity') for row in head['journal'].values()):
                raise VaultError('Legacy transport forbidden after logical journal activation')
            if operation in head['journal'] or len(head['journal']) >= MAX_JOURNAL:
                raise VaultError('Duplicate or full transport journal; no eviction')
            if method == 'editMessageText' and not any(
                    row['epoch']==lease.epoch and row['method']=='sendMessage'
                    and row['status']=='acknowledged' and str(row['payload']['chat_id'])==str(payload['chat_id'])
                    and row['receipts']==[payload['message_id']] for row in head['journal'].values()):
                raise VaultError('Edit requires an acknowledged send in this epoch and destination')
            head['journal'][operation] = dict(epoch=lease.epoch,method=method,payload=payload,status='intent',receipts=[])
            return self._write(db,old,head,valid_until=head['owner']['expires_at'])

    def begin_logical(self, lease, stream, method, payload, root, previous, *, allow_retry=False, shared_cooldown=False):
        """Atomically bind the identity to the authenticated mirrored state."""
        from operation_identity import resolve, operation_id, reject_overlap
        payload = _payload(method,payload)
        root = self._outside(root)
        with self._tx() as db:
            old,head = self._read(db)
            self._owner(head,lease)
            anchors, checkpoints = _verified_checkpoints(root)
            if head['owner']['root'] != str(root) or previous != head['anchors'] or anchors != previous:
                raise VaultError('Logical intent checkpoint mismatch')
            identity = resolve(stream,method,payload,checkpoints,head['journal'])
            blocked=checkpoints[NAMES[0]].get('signal_quarantine',{}).get('blocked',{})
            if ((identity['kind']=='alert' and identity['key'] in blocked)
                    or (identity['kind']=='edit' and head['journal'][identity['parent']]['identity']['key'] in blocked)):
                raise VaultError('Quarantined logical operation requires review')
            operation = operation_id(self.scope,identity)
            if shared_cooldown:
                self._check_bot_cooldown(head)
            existing = head['journal'].get(operation)
            name = NAMES[0] if stream == 'alert' else NAMES[2]
            if existing is not None:
                if (not allow_retry or existing.get('retry_policy') is not True
                        or existing['epoch'] != lease.epoch or existing['status'] != 'rejected'
                        or existing['identity'] != identity or existing['method'] != method
                        or canonical(existing['payload']) != canonical(payload)
                        or not existing['rejections'][-1]['retryable']
                        or len(existing['rejections']) >= MAX_RETRY_ATTEMPTS
                        or previous[name][0] <= existing['attempt_anchor'][0]):
                    raise VaultError('Logical retry not authorized')
                remaining = existing['rejections'][-1]['not_before_ms'] - self._now(head)
                if remaining > 0:
                    from fenced_runtime import RetryDeferred
                    raise RetryDeferred((remaining+999)//1000)
            else:
                capacity = self._alert_capacity(head)
                if capacity is not None:
                    if stream == 'alert':
                        if capacity['held'] < 1:
                            raise VaultError('New alert requires reserved journal capacity')
                        # Consume protection in the SAME transaction as the new row.
                        capacity['held'] -= 1
                    else:
                        # A manual copy also needs one future confirmation row.
                        # Protect it from later alert admission in the same tx.
                        holds = capacity['confirm_holds']
                        free = MAX_JOURNAL-len(head['journal'])-capacity['held']-len(holds)
                        if identity['kind']=='confirmation' and identity['parent'] in holds:
                            holds.remove(identity['parent'])
                        else:
                            needed = 2 if identity['kind']=='manual' else 1
                            if free < needed:
                                from dispatch_control import JournalCapacityDeferred
                                raise JournalCapacityDeferred()
                            if identity['kind']=='manual':
                                holds.append(operation)
                if len(head['journal']) >= MAX_JOURNAL:
                    raise VaultError('Full logical journal')
            reject_overlap(identity,{k:v for k,v in head['journal'].items() if k!=operation})
            # A legacy alert/confirmation may not have a recoverable identity.
            # Refuse strict traffic rather than guessing which episode it was.
            if any(not row.get('identity') for row in head['journal'].values()):
                raise VaultError('Legacy journal requires migration review')
            if _anchors(root) != previous:
                raise VaultError('Checkpoint changed during logical intent')
            if existing is not None:
                existing.update(status='intent',attempt_anchor=previous[name])
            else:
                head['journal'][operation] = dict(epoch=lease.epoch,method=method,payload=payload,status='intent',receipts=[],identity=identity)
                if allow_retry:
                    head['journal'][operation].update(retry_policy=True,rejections=[],attempt_anchor=previous[name])
            self._write(db,old,head,valid_until=head['owner']['expires_at'])
        return operation

    def record_rejection(self, lease, operation, *, code, retry_after, shared_cooldown=False):
        """Trusted isolated transport evidence only; never infer from timeout/5xx.

        Code 0 means verified pre-connection timeout; 4xx means explicit rejection.
        Only 0/429 may be retried, same logical identity, bounded attempts.
        """
        if (type(code) is not int or not (code==0 or 400<=code<500)
                or type(retry_after) is not int or not 0<=retry_after<=86400):
            raise VaultError('Invalid confirmed rejection evidence')
        with self._tx() as db:
            old,head=self._read(db)
            now=self._owner(head,lease,active=False)
            row=head['journal'].get(operation)
            if (not row or row['epoch']!=lease.epoch or row['status']!='exposed'
                    or row.get('retry_policy') is not True):
                raise VaultError('No exposed retry-enabled intent')
            history=row['rejections']
            if len(history)>=MAX_RETRY_ATTEMPTS:
                raise VaultError('Retry budget exceeded')
            delay=max(retry_after, 2**(len(history)+1))
            history.append(dict(code=code,retryable=code in (0,429),not_before_ms=now+delay*1000))
            row['status']='rejected'
            if shared_cooldown and code==429:
                self._extend_bot_cooldown(head,now,delay)
            self._write(db,old,head)
            return delay

    def _check_bot_cooldown(self, head):
        until=head.get('bot_cooldown_ms',0)
        if type(until) is not int or until<0:
            raise VaultError('Invalid shared cooldown')
        remaining=until-self._now(head)
        if remaining>0:
            from dispatch_control import BotCooldownDeferred
            raise BotCooldownDeferred((remaining+999)//1000)

    def _extend_bot_cooldown(self, head, now, delay):
        head['bot_cooldown_ms']=max(head.get('bot_cooldown_ms',0),now+delay*1000)

    def check_bot_cooldown(self, lease):
        with self._tx() as db:
            _,head=self._read(db)
            self._owner(head,lease)
            self._check_bot_cooldown(head)

    def _alert_capacity(self, head):
        capacity = head['owner'].get('alert_capacity')
        if capacity is not None and (
                not isinstance(capacity, dict) or set(capacity) != {'held','manual_floor','confirm_holds'}
                or type(capacity['held']) is not int or not 0 <= capacity['held'] <= MAX_JOURNAL
                or type(capacity['manual_floor']) is not int or not 0 <= capacity['manual_floor'] <= MAX_JOURNAL
                or not isinstance(capacity['confirm_holds'],list)
                or any(not isinstance(op,str) or op not in head['journal']
                       or head['journal'][op]['epoch']!=head['epoch']
                       or head['journal'][op].get('identity',{}).get('kind')!='manual'
                       for op in capacity['confirm_holds'])
                or len(set(capacity['confirm_holds']))!=len(capacity['confirm_holds'])
                or len(head['journal']) + capacity['held'] + len(capacity['confirm_holds']) > MAX_JOURNAL):
            raise VaultError('Invalid protected journal capacity')
        return capacity

    def reserve_alert_capacity(self, lease, slots, *, manual_floor):
        """Owner-scoped aggregate protection, not a per-observation ticket.

        Increase only; manual mutations cannot consume held slots. A new alert
        row consumes one slot atomically; an existing retry consumes none.
        Manual copies protect a separate confirmation slot until consumed.
        No journal deletion. Unused protection ends only with reviewed ownership.
        manual_floor is the headroom left unprotected when increasing the hold,
        not a permanent manual quota. All callers remain trusted reference code.
        """
        if (type(slots) is not int or slots < 0 or type(manual_floor) is not int
                or not 0 <= manual_floor <= MAX_JOURNAL):
            raise VaultError('Invalid reservation request')
        with self._tx() as db:
            old,head = self._read(db)
            self._owner(head,lease)
            capacity = self._alert_capacity(head)
            if capacity is not None and capacity['manual_floor'] != manual_floor:
                raise VaultError('Protected capacity configuration cannot change in epoch')
            if capacity is not None and capacity['held'] >= slots:
                self._owner(head,lease)
                return True
            holds = [] if capacity is None else capacity['confirm_holds']
            if len(head['journal']) + slots + manual_floor + len(holds) > MAX_JOURNAL:
                return False
            if capacity is None and any(row['epoch']==head['epoch'] for row in head['journal'].values()):
                raise VaultError('Activate capacity protection before first epoch operation')
            if any(not row.get('identity') for row in head['journal'].values()):
                raise VaultError('Legacy evidence requires migration before capacity protection')
            head['owner']['alert_capacity'] = dict(held=slots,manual_floor=manual_floor,confirm_holds=holds)
            self._write(db,old,head,valid_until=head['owner']['expires_at'])
            return True

    def alert_capacity_status(self, lease):
        with self._tx() as db:
            _,head = self._read(db)
            self._owner(head,lease)
            capacity = self._alert_capacity(head)
            return None if capacity is None else dict(held=capacity['held'],manual_floor=capacity['manual_floor'],confirmation_held=len(capacity['confirm_holds']))

    def journal_remaining(self, lease):
        """Advisory headroom, not a reservation against concurrent publishers."""
        with self._tx() as db:
            _,head=self._read(db)
            self._owner(head,lease)
            return max(0,MAX_JOURNAL-len(head['journal']))

    def record_read_rate_limit(self, lease, retry_after):
        """Trusted read-side 429; durable, monotonic maximum, no fake send row."""
        if type(retry_after) is not int or not 0<=retry_after<=86400:
            raise VaultError('Invalid read cooldown evidence')
        with self._tx() as db:
            old,head=self._read(db)
            now=self._owner(head,lease,active=False)
            self._extend_bot_cooldown(head,now,max(1,retry_after))
            return self._write(db,old,head)

    def gate(self, lease, operation, method, payload):
        with self._tx() as db:
            old,head = self._read(db)
            self._owner(head,lease)
            row = head['journal'].get(operation)
            if row is None or row['epoch'] != lease.epoch or row['status'] != 'intent' or row['method'] != method or canonical(row['payload']) != canonical(_payload(method,payload)):
                raise VaultError('Missing matching durable intent')
            # Consume authorization once before transport, atomically. Even if
            # caller dies before sending, status stays ambiguous, never retried.
            row['status'] = 'exposed'
            return self._write(db,old,head,valid_until=head['owner']['expires_at'])

    def verify_exposed(self, lease, operation, method, payload):
        """Recheck after the durable gate commit, before invoking fake transport.

        Not atomic with a network request. No other owner can take over while
        this exposure remains unresolved, even if the lease later expires.
        """
        with self._tx() as db:
            _,head = self._read(db)
            self._owner(head,lease)
            row = head['journal'].get(operation)
            if row is None or row['epoch'] != lease.epoch or row['status'] != 'exposed' or row['method'] != method or canonical(row['payload']) != canonical(_payload(method,payload)):
                raise VaultError('Exposed operation no longer verified')
            self._owner(head,lease)

    def acknowledge(self, lease, operation, result):
        with self._tx() as db:
            old,head = self._read(db)
            self._owner(head,lease,active=False)  # late actual receipt is evidence
            row = head['journal'].get(operation)
            if row is None or row['epoch'] != lease.epoch or row['status'] != 'exposed':
                raise VaultError('No exposed intent to acknowledge')
            invalid = False
            try:
                row['receipts'] = _receipts(row['method'],row['payload'],result)
            except VaultError:
                # A partial batch is evidence, NOT a mapping of source to destination.
                rows = result if isinstance(result,list) else [result]
                row['receipts'] = list(dict.fromkeys(r['message_id'] for r in rows[:100]
                    if isinstance(r,dict) and type(r.get('message_id')) is int and r['message_id'] > 0))
                invalid = True
            row['status'] = 'uncertain' if invalid else 'acknowledged'
            receipt = self._write(db,old,head)
        if invalid:
            raise VaultError('Partial or invalid result preserved for review')
        return receipt

    def mirror_checkpoint(self, root, lease, previous):
        """Persist exactly one verified local checkpoint advance while owned.

        Trusted caller serializes BOTH local checkpoint writers for the entire
        local-save/mirror sequence and holds the session lock. No network I/O
        under that mutex. A lost response requires inspection, not retry.
        """
        root = self._outside(root)
        with self._tx() as db:
            old,head = self._read(db)
            self._owner(head,lease)
            if head['owner']['root'] != str(root) or previous != head['anchors']:
                raise VaultError('Mirror workspace or predecessor mismatch')
            anchors = _anchors(root)
            _progress(anchors,previous)
            advanced = [n for n in anchors if anchors[n] != previous[n]]
            if len(advanced) != 1 or anchors[advanced[0]][0] != previous[advanced[0]][0]+1:
                raise VaultError('Mirror requires exactly one checkpoint advance')
            revision = old.revision+1
            blob = seal(root,self.snapshot_key,self.scope+'/f3',revision)
            sealed_anchors, checkpoints = _verified_checkpoints(root)
            if sealed_anchors != anchors:
                raise VaultError('Checkpoint changed during mirror')
            from operation_identity import mark_settled
            mark_settled(head['journal'],checkpoints,anchors)
            if _anchors(root) != anchors:
                raise VaultError('Checkpoint changed during receipt matching')
            head.update(snapshot_revision=revision,snapshot=base64.b64encode(blob).decode('ascii'),anchors=anchors)
            return self._write(db,old,head,valid_until=head['owner']['expires_at'])

    def checkpoint_anchors(self, lease, root):
        with self._tx() as db:
            _,head = self._read(db)
            self._owner(head,lease)
            if head['owner']['root'] != str(self._outside(root)):
                raise VaultError('Mirror workspace mismatch')
            return head['anchors']

    def register_receiver(self, lease, root, previous):
        """Bind one receiver to an owned epoch, not merely one Python object."""
        root=self._outside(root)
        with self._tx() as db:
            old,head=self._read(db)
            self._owner(head,lease)
            owner=head['owner']
            if (owner['root']!=str(root) or head['anchors']!=previous
                    or _anchors(root)!=previous or owner.get('receiver') is not None):
                raise VaultError('Receiver ownership already bound or checkpoint mismatch')
            token=secrets.token_hex(32)
            owner['receiver']=token
            self._write(db,old,head,valid_until=owner['expires_at'])
        return token

    def verify_receiver(self, lease, token, root, previous, *, proof=None, shared_cooldown=False):
        """Guard a read/acknowledging poll against exact mirrored state.

        Not atomic with external transport, and not a provider-side fence.
        Caller also enforces fresh, single-use proof from this receiver.
        """
        root=self._outside(root)
        with self._tx() as db:
            _,head=self._read(db)
            self._owner(head,lease)
            owner=head['owner']
            if (owner['root']!=str(root) or head['anchors']!=previous
                    or _anchors(root)!=previous or not isinstance(token,str)
                    or not hmac.compare_digest(token,owner.get('receiver',''))):
                raise VaultError('Receiver fence rejected')
            if proof is not None and latest(root/NAMES[2])[1]['manual'].get('receiver_batch')!=proof:
                raise VaultError('Offset proof not independently mirrored')
            if shared_cooldown:
                self._check_bot_cooldown(head)
            self._owner(head,lease)

    def recovery_evidence(self, expected):
        """Read exact pinned snapshot and journal; never create a runnable workspace."""
        if not isinstance(expected,Receipt):
            raise VaultError('Pinned receipt required')
        with self._tx() as db:
            actual,head = self._read(db)
            if actual != expected:
                raise VaultError('Pinned head mismatch')
            with tempfile.TemporaryDirectory() as d:
                root = Path(d)
                restore(root,base64.b64decode(head['snapshot'],validate=True),self.snapshot_key,self.scope+'/f3',head['snapshot_revision'])
                if _anchors(root) != head['anchors']:
                    raise VaultError('Mirrored anchors mismatch')
                return dict(epoch=head['epoch'],owned=head['owner'] is not None,
                            anchors=head['anchors'],journal=head['journal'],
                            checkpoints={n:latest(root/n)[1] for n in NAMES[::2]})

    def export_terminal_journal(self, expected):
        """Quiescent pinned export only. Leaves every live journal row intact."""
        from journal_archive import seal_terminal_journal
        if not isinstance(expected,Receipt):
            raise VaultError('Exact pinned archive head required')
        with self._tx() as db:
            actual,head=self._read(db)
            if actual!=expected or head['owner'] is not None:
                raise VaultError('Archive requires exact unowned head')
            return seal_terminal_journal(self.scope,self.key,actual,head['journal'])

    def verify_terminal_journal(self, expected, blob):
        """Read evidence only; not an authorization or journal restoration."""
        from journal_archive import open_terminal_journal
        return open_terminal_journal(self.scope,self.key,expected,blob)

    def retire_unexposed(self, expected, *, termination_reviewed=False):
        """Explicit reference-only abandonment when this epoch has NO intents.

        The operator declaration is not independently verified process death.
        Any recorded intent, even unexposed, requires separate reconciliation.
        No automatic takeover or scanner start. Unmirrored changes may be lost.
        """
        if not isinstance(expected,Receipt) or termination_reviewed is not True:
            raise VaultError('Pinned receipt and explicit termination review required')
        with self._tx() as db:
            old,head = self._read(db)
            owner = head['owner']
            if old != expected or owner is None or self._now(head) < owner['expires_at']:
                raise VaultError('Owner not confirmed abandoned')
            if any(row['epoch']==head['epoch'] for row in head['journal'].values()):
                raise VaultError('Transport evidence requires reconciliation')
            head['owner'] = None
            return self._write(db,old,head)

    def reconcile_expired(self, expected, *, termination_reviewed=False):
        """Explicit offline retirement of a fully acknowledged logical epoch.

        No supplied or fabricated receipts, no automatic takeover. The trusted
        operator must independently establish process termination; declaration
        is not proof. Any unmatchable record or uncertainty blocks transaction.
        """
        from operation_identity import reconcile_acknowledged, mark_settled
        from state_store import save_checkpoint
        if not isinstance(expected,Receipt) or termination_reviewed is not True:
            raise VaultError('Pinned receipt and termination review required')
        with self._tx() as db:
            old,head = self._read(db)
            owner = head['owner']
            if old != expected or owner is None or self._now(head) < owner['expires_at']:
                raise VaultError('Owner not confirmed expired')
            with tempfile.TemporaryDirectory() as d:
                root = Path(d)
                restore(root,base64.b64decode(head['snapshot'],validate=True),self.snapshot_key,self.scope+'/f3',head['snapshot_revision'])
                if _anchors(root) != head['anchors']:
                    raise VaultError('Mirrored anchors mismatch')
                checkpoints = {n:latest(root/n)[1] for n in NAMES[::2]}
                before = canonical(checkpoints)
                if not any(row['epoch']==head['epoch'] for row in head['journal'].values()):
                    raise VaultError('Use explicit empty-epoch retirement')
                reconcile_acknowledged(self.scope,head['journal'],head['epoch'],checkpoints)
                if canonical(checkpoints) != before:
                    for name,state in checkpoints.items():
                        if canonical(state) != canonical(latest(root/name)[1]):
                            save_checkpoint(root/name,state)
                revision=old.revision+1
                anchors=_anchors(root)
                mark_settled(head['journal'],checkpoints,anchors)
                blob=seal(root,self.snapshot_key,self.scope+'/f3',revision)
                head.update(snapshot_revision=revision,snapshot=base64.b64encode(blob).decode('ascii'),anchors=anchors,owner=None)
                return self._write(db,old,head)

    def retire_rejected_epoch(self, expected, *, termination_reviewed=False, cancel_confirmed=False):
        """Reference-only explicit cancellation, never cross-epoch retry.
        The existing process must be independently stopped by the operator.
        Mixed acknowledged/rejected, ambiguous and legacy epochs remain blocked.
        """
        from recovery_closure import retire_rejections
        from state_store import save_checkpoint
        if not isinstance(expected,Receipt) or termination_reviewed is not True or cancel_confirmed is not True:
            raise VaultError('Exact pin and explicit termination/cancellation review required')
        with self._tx() as db:
            old,head=self._read(db)
            owner=head['owner']
            if old!=expected or owner is None or self._now(head)<owner['expires_at']:
                raise VaultError('Owner not confirmed expired')
            with tempfile.TemporaryDirectory() as d:
                root=Path(d)
                restore(root,base64.b64decode(head['snapshot'],validate=True),self.snapshot_key,self.scope+'/f3',head['snapshot_revision'])
                if _anchors(root)!=head['anchors']:
                    raise VaultError('Mirrored anchors mismatch')
                checkpoints={n:latest(root/n)[1] for n in NAMES[::2]}
                retire_rejections(self.scope,head['journal'],head['epoch'],checkpoints)
                for name,state in checkpoints.items():
                    if canonical(state)!=canonical(latest(root/name)[1]):
                        save_checkpoint(root/name,state)
                revision=old.revision+1
                anchors=_anchors(root)
                blob=seal(root,self.snapshot_key,self.scope+'/f3',revision)
                head.update(snapshot_revision=revision,snapshot=base64.b64encode(blob).decode('ascii'),anchors=anchors,owner=None)
                return self._write(db,old,head)

    def release(self, root, lease, expected, *, reviewed_operations):
        """Explicit quiescent release only; review declaration is NOT proof of
        scanner/Telegram reconciliation. No automatic abandoned-owner release.
        """
        if not isinstance(expected,Receipt):
            raise VaultError('Pinned receipt required')
        root = self._outside(root)
        with session_lock(root/'.scanner-session.lock'):
            with self._tx() as db:
                old,head = self._read(db)
                self._owner(head,lease)
                if old != expected or head['owner']['root'] != str(root):
                    raise VaultError('Pinned head or workspace mismatch')
                own = {k:v for k,v in head['journal'].items() if v['epoch']==lease.epoch}
                if any(v['status']!='acknowledged' for v in own.values()) or set(reviewed_operations)!=set(own):
                    raise VaultError('Unresolved or unreviewed transport evidence')
                anchors = _anchors(root)
                _progress(anchors,head['anchors'])
                if any(v.get('identity') for v in own.values()):
                    from operation_identity import reconcile_acknowledged
                    if anchors != head['anchors']:
                        raise VaultError('Logical release requires exact mirrored checkpoint')
                    checkpoints={n:latest(root/n)[1] for n in NAMES[::2]}
                    before=canonical(checkpoints)
                    reconcile_acknowledged(self.scope,head['journal'],lease.epoch,checkpoints)
                    if canonical(checkpoints)!=before:
                        raise VaultError('Logical receipts require explicit recovery reconciliation')
                revision = old.revision+1
                blob = seal(root,self.snapshot_key,self.scope+'/f3',revision)
                expiry = head['owner']['expires_at']
                head.update(snapshot_revision=revision,snapshot=base64.b64encode(blob).decode('ascii'),anchors=anchors,owner=None)
                return self._write(db,old,head,valid_until=expiry)


class ReferenceTransport:
    """Guard a supplied OFFLINE fake transport, not an enabled Telegram client.

    Do not retry an operation on any error. The stable operation id must be
    assigned by the future integration. Acknowledgement failure is unresolved.
    """
    def __init__(self, store, lease, transport):
        self.store,self.lease,self.transport = store,lease,transport

    def send(self, operation, method, payload):
        frozen = _payload(method,payload)
        self.store.begin(self.lease,operation,method,frozen)
        self.store.gate(self.lease,operation,method,frozen)
        self.store.verify_exposed(self.lease,operation,method,frozen)
        result = self.transport(method,frozen)
        self.store.acknowledge(self.lease,operation,result)
        return result
