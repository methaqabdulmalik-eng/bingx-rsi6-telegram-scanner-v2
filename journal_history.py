"""Synthetic-only authenticated historical journal, SQLite transaction participant.
Caller owns BEGIN IMMEDIATE and commits the head and archive in the same tx.
No independent commit, deletion of historical evidence, or production entrypoint.
"""
import hashlib
import hmac
import json
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from journal_compaction_plan import canonical, operation_id, PlanError
from head_codec import pack, unpack

TABLE = 'f55_history'
MAX_ROWS = 16384
MAX_BYTES = 64 * 1024 * 1024


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


class History:
    def __init__(self, scope, key, *, compact=False):
        if not isinstance(scope, str) or not scope or not isinstance(key, bytes) or len(key) != 32:
            raise PlanError('Invalid history binding')
        if type(compact) is not bool:
            raise PlanError('Invalid history compression option')
        self.compact = compact
        self.scope = scope
        self.key = hmac.new(key, b'F.5.5b historical journal v1', hashlib.sha256).digest()
        self._cached_index = None  # one immutable index, never cached payloads

    def _aad(self, generation):
        return canonical(['F.5.5b history v1', self.scope, generation])

    def _validate(self, rows):
        if not isinstance(rows, dict) or len(rows) > MAX_ROWS:
            raise PlanError('History capacity exceeded')
        targets = set()
        children = {}
        for op, row in rows.items():
            if not isinstance(row, dict) or row.get('status') != 'acknowledged' or row.get('settlement_conflict'):
                raise PlanError('Nonterminal history')
            i = row.get('identity')
            ids = row.get('receipts')
            p = row.get('payload')
            if not isinstance(i, dict) or operation_id(self.scope, i) != op or not isinstance(p, dict) or not isinstance(ids, list) or len(ids)!=1 or type(ids[0]) is not int or ids[0]<=0 or not isinstance(i.get('destination'),str) or not i['destination'] or str(p.get('chat_id')) != i['destination'] or p.get('parse_mode')!='HTML' or not isinstance(p.get('text'),str) or not p['text']:
                raise PlanError('Invalid history identity or receipt')
            if type(row.get('epoch')) is not int or row['epoch']<1:
                raise PlanError('Invalid history epoch')
            if i.get('kind')=='alert' and row.get('method')=='sendMessage':
                if set(i)!={'kind','key','episode','destination'} or not isinstance(i['key'],str) or not i['key'] or not isinstance(i['episode'],str) or len(i['episode'])!=64 or any(c not in '0123456789abcdef' for c in i['episode']):
                    raise PlanError('Invalid alert identity')
                anchor=row.get('settled_anchor')
                if not isinstance(anchor,list) or len(anchor)!=2 or type(anchor[0]) is not int or anchor[0]<=0 or not isinstance(anchor[1],str) or len(anchor[1])!=64 or any(c not in '0123456789abcdef' for c in anchor[1]):
                    raise PlanError('Missing settlement')
                target=(i['destination'], ids[0])
                if target in targets: raise PlanError('Ambiguous historical target')
                targets.add(target)
            elif i.get('kind')=='edit' and row.get('method')=='editMessageText':
                if set(i)!={'kind','parent','destination'} or type(p.get('message_id')) is not int or p['message_id']!=ids[0] or not isinstance(i['parent'],str):
                    raise PlanError('Invalid historical edit')
                parent=rows.get(i['parent'],{})
                if parent.get('identity',{}).get('kind')!='alert' or parent['identity'].get('destination')!=i['destination'] or parent.get('receipts')!=ids or parent.get('epoch')!=row.get('epoch'):
                    raise PlanError('Missing historical parent')
                children[i['parent']]=children.get(i['parent'],0)+1
            else: raise PlanError('Unsupported historical operation')
        if any(children.get(op)!=1 for op,row in rows.items() if row['identity']['kind']=='alert'):
            raise PlanError('Incomplete historical pair')
        return targets

    def check_active(self, active, rows, *, old_active=None):
        """Never reject an actual ACK solely for target collision. Block NEW intents.
        Archived IDs and dependencies must never re-enter active state.
        """
        return self.check_index(active, (frozenset(rows), frozenset(self._validate(rows))), old_active=old_active)

    def check_index(self, active, index, *, old_active=None):
        ids, targets = index
        if not isinstance(active,dict) or not ids.isdisjoint(active):
            raise PlanError('Historical identity cannot re-enter active journal')
        for op,row in active.items():
            ident=row.get('identity',{})
            if ident.get('parent') in ids:
                raise PlanError('Historical parent cannot authorize a new operation')
            # Block any live edit of an archived target, including ambiguous
            # resolution against a newer send with the same receipt ID.
            if row.get('method')=='editMessageText':
                p=row.get('payload',{})
                if (str(p.get('chat_id')),p.get('message_id')) in targets:
                    raise PlanError('Historical edit target blocked')
        if old_active is not None and not old_active.keys()<=active.keys():
            raise PlanError('Unexpected removal outside explicit compaction')

    def init(self, db):
        db.execute(f'CREATE TABLE {TABLE} (id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL, blob BLOB NOT NULL)')

    def _verified_blob(self, db, ref):
        if not isinstance(ref,dict) or set(ref)!={'generation','sha256','count'} or type(ref['generation']) is not int or not 1<=ref['generation']<2**63 or type(ref['count']) is not int or not 0<=ref['count']<=MAX_ROWS:
            raise PlanError('Invalid history reference')
        entries=db.execute(f'SELECT generation,blob FROM {TABLE}').fetchall()
        if len(entries)!=1: raise PlanError('Missing history')
        generation,blob=entries[0]
        if generation!=ref['generation'] or not isinstance(blob,bytes) or not 28<=len(blob)<=MAX_BYTES+28 or _sha(blob)!=ref['sha256']:
            raise PlanError('History reference mismatch')
        return generation,blob

    def _decode(self, generation, blob, count):
        try:
            plaintext=AESGCM(self.key).decrypt(blob[:12],blob[12:],self._aad(generation))
            rows=json.loads(unpack(plaintext,MAX_BYTES))
        except Exception as exc: raise PlanError('History authentication failed') from exc
        targets=self._validate(rows)
        if len(rows)!=count: raise PlanError('History count mismatch')
        return rows, (frozenset(rows), frozenset(targets))

    def read(self, db, ref):
        generation,blob=self._verified_blob(db,ref)
        rows,_=self._decode(generation,blob,ref['count'])
        return rows

    def index(self, db, ref):
        # Always re-read and hash the actual ciphertext. Cache only derived
        # immutable IDs/targets, bound to the exact authenticated reference.
        generation,blob=self._verified_blob(db,ref)
        key=(generation,ref['sha256'],ref['count'],MAX_ROWS,MAX_BYTES)
        cached=self._cached_index
        if cached is not None and cached[0]==key:
            return cached[1]
        _,index=self._decode(generation,blob,ref['count'])
        self._cached_index=(key,index)
        return index

    def append(self, db, old_ref, new_rows):
        old={} if old_ref is None else self.read(db,old_ref)
        if set(old)&set(new_rows): raise PlanError('Historical duplicate')
        rows={**old,**new_rows}
        self._validate(rows)
        generation=1 if old_ref is None else old_ref['generation']+1
        if generation>=2**63: raise PlanError('History generation exhausted')
        plain=canonical(rows)
        if len(plain)>MAX_BYTES: raise PlanError('History byte capacity exceeded')
        nonce=secrets.token_bytes(12)
        encoded=pack(plain,MAX_BYTES,compact=self.compact)
        blob=nonce+AESGCM(self.key).encrypt(nonce,encoded,self._aad(generation))
        if old_ref is None: db.execute(f'INSERT INTO {TABLE} VALUES(1,?,?)',(generation,blob))
        else:
            cur=db.execute(f'UPDATE {TABLE} SET generation=?,blob=? WHERE id=1 AND generation=?',(generation,blob,old_ref['generation']))
            if cur.rowcount!=1: raise PlanError('History CAS failed')
        ref={'generation':generation,'sha256':_sha(blob),'count':len(rows)}
        if self.read(db,ref)!=rows: raise PlanError('History verification failed')
        return ref,rows
