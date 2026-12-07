"""F.6.3c PostgreSQL synthetic adapter. No scanner or production entrypoint.
Trusted adapter, externally supplied exact pin. No automatic retry or takeover.
Connection factories must connect to the isolated fixture, never a live service.
"""
from contextlib import contextmanager
import hashlib
import hmac
import json
import re
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from delta_ledger import (Pin, GENESIS, ZERO, LedgerError, canonical, sha,
                          integer, hex64, _fresh, transition, MAX_EVENTS,
                          MAX_EVENT_BYTES, MAX_TOTAL_BYTES, MAX_TTL_MS)

class PostgresLedger:
    def __init__(self,connect,scope,key,*,synthetic_only=False):
        if (synthetic_only is not True or not callable(connect)
                or not isinstance(scope,str) or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',scope)
                or not isinstance(key,bytes) or len(key)!=32):
            raise LedgerError('explicit synthetic binding required')
        self.connect=connect
        self.scope=scope
        self.key=hmac.new(key,b'F.6.3c postgres delta ledger\0'+scope.encode('ascii'),hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F.6.3c genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['F.6.3c postgres',self.scope,rev,previous])

    @contextmanager
    def _tx(self,connect=None):
        db=(connect or self.connect)()
        try:
            db.set_session(isolation_level='READ COMMITTED',readonly=False,autocommit=False)
            with db.cursor() as cur:
                cur.execute("SET LOCAL synchronous_commit = on")
                cur.execute("SET LOCAL lock_timeout = '3s'")
                cur.execute("SET LOCAL statement_timeout = '10s'")
                cur.execute("SET LOCAL idle_in_transaction_session_timeout = '15s'")
                yield cur
            db.commit()
        except BaseException:
            try: db.rollback()
            except Exception: pass
            raise
        finally: db.close()

    def bootstrap(self,admin_connect):
        """Explicit fixture initialization using separately supplied admin role."""
        if not callable(admin_connect): raise LedgerError('bootstrap role required')
        with self._tx(admin_connect) as cur:
            cur.execute('INSERT INTO f63_candidate.head(scope,revision,digest,genesis_tag) VALUES(%s,0,%s,%s)',
                        (self.scope,ZERO,self._genesis_tag()))
        return GENESIS

    def _now(self,cur):
        cur.execute('SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint')
        return cur.fetchone()[0]

    def _apply_event(self,state,event,previous):
        return transition(state,event)

    def _replay(self,cur,expected):
        if not isinstance(expected,Pin): raise LedgerError('exact external pin required')
        cur.execute('SELECT revision,digest,genesis_tag FROM f63_candidate.head WHERE scope=%s FOR UPDATE',(self.scope,))
        row=cur.fetchone()
        if row is None: raise LedgerError('missing scope; no reset')
        rev,digest,tag=row
        if Pin(rev,digest)!=expected or not hex64(tag) or not hmac.compare_digest(tag,self._genesis_tag()):
            raise LedgerError('pinned head or genesis mismatch')
        state=_fresh(); prior=GENESIS; total=0
        cur.execute('SELECT revision,previous,digest,blob FROM f63_candidate.event WHERE scope=%s ORDER BY revision',(self.scope,))
        for rev,previous,digest,data in cur:
            blob=bytes(data) if isinstance(data,(bytes,memoryview)) else None
            total+=len(blob) if blob is not None else MAX_TOTAL_BYTES+1
            if (rev!=prior.revision+1 or rev>expected.revision or previous!=prior.digest
                    or blob is None or not 28<=len(blob)<=MAX_EVENT_BYTES+28
                    or total>MAX_TOTAL_BYTES or sha(blob)!=digest):
                raise LedgerError('event chain integrity/bound failed')
            try:
                raw=AESGCM(self.key).decrypt(blob[:12],blob[12:],self._aad(rev,previous))
                event=json.loads(raw)
                if canonical(event)!=raw: raise LedgerError('noncanonical event')
                self._apply_event(state,event,prior)
            except Exception as exc: raise LedgerError('event authentication/replay failed') from exc
            prior=Pin(rev,digest)
        if prior!=expected: raise LedgerError('incomplete event chain')
        return state,total

    def inspect(self,expected):
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            return {**state,'owner':state['owner'] is not None}

    def append(self,expected,command,*,_fault=None):
        return self._append_atomic(expected,command,_fault=_fault)

    def _append_atomic(self,expected,command,*,_fault=None,_extra=None):
        """Trusted subclass extension, same transaction, before final clock check."""
        if not isinstance(command,dict) or 'at' in command: raise LedgerError('provider clock only')
        try: command=json.loads(canonical(command))
        except Exception as exc: raise LedgerError('invalid command') from exc
        with self._tx() as cur:
            state,total=self._replay(cur,expected)
            at=self._now(cur)
            event={**command,'at':at}
            previous_expiry=state['expiry']
            self._apply_event(state,event,expected)
            rev=expected.revision+1
            if rev>MAX_EVENTS: raise LedgerError('event capacity exhausted')
            raw=canonical(event)
            if len(raw)>MAX_EVENT_BYTES or total+len(raw)+28>MAX_TOTAL_BYTES:
                raise LedgerError('byte capacity exhausted')
            nonce=secrets.token_bytes(12)
            blob=nonce+AESGCM(self.key).encrypt(nonce,raw,self._aad(rev,expected.digest))
            pin=Pin(rev,sha(blob))
            cur.execute('INSERT INTO f63_candidate.event(scope,revision,previous,digest,blob) VALUES(%s,%s,%s,%s,%s)',
                        (self.scope,rev,expected.digest,pin.digest,blob))
            cur.execute('UPDATE f63_candidate.head SET revision=%s,digest=%s WHERE scope=%s AND revision=%s AND digest=%s',
                        (rev,pin.digest,self.scope,expected.revision,expected.digest))
            if cur.rowcount!=1: raise LedgerError('CAS not confirmed')
            if _extra is not None: _extra(cur,expected,pin)
            now=self._now(cur)
            if not integer(now,at,2**63-1-MAX_TTL_MS): raise LedgerError('clock regressed')
            kind=event['kind']
            if kind=='claim' and now>=state['expiry']: raise LedgerError('lease expired before commit')
            if kind in ('renew','intent','expose','release','checkpoint','complete','manual_ingest','retry_rejected') and now>=previous_expiry:
                raise LedgerError('previous lease expired before commit')
            if kind=='renew' and now>=state['expiry']: raise LedgerError('renewed lease expired before commit')
            if _fault is not None: _fault('before_commit',pin)
        if _fault is not None: _fault('after_commit',pin)
        return pin
