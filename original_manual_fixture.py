"""F.7c.1b.3c.3a: run original ManualPublisher.run_one against pinned PG.

Synthetic transport only. The ledger, not the legacy shadow state, is the
authority. Every legacy checkpoint must agree with authenticated replay.
No network, production integration, owner takeover or parallel sends.
"""
import copy
import math
import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from manual_publisher import ManualPublisher
from manual_confirmation_ledger import ManualConfirmationLedger,confirmation_payload
from parallel_manual_ledger import ParallelManualLedger
from manual_copy_fixture import ManualScript
from attempt_postgres_ledger import evidence_body
from delta_ledger import LedgerError

class _Rejected(Exception):
    def __init__(self,code,retry_after=0):
        self.code=code; self.retry_after=retry_after
        super().__init__('synthetic confirmed rejection')

class _ConfirmationDeferred(Exception):
    pass

def _same(a,b):
    # Legacy arithmetic uses seconds, ledger uses integer milliseconds.
    # Only time fields admit a sub-millisecond rounding tolerance.
    if type(a) is not type(b):
        if type(a) not in (int,float) or type(b) not in (int,float): return False
    if isinstance(a,dict):
        return isinstance(b,dict) and set(a)==set(b) and all(
            math.isclose(a[k],b[k],rel_tol=0,abs_tol=0.000001)
            if k in ('ready_at','cooldown_until') and type(a[k]) in (int,float) and type(b[k]) in (int,float)
            else _same(a[k],b[k]) for k in a)
    if isinstance(a,list):
        return isinstance(b,list) and len(a)==len(b) and all(_same(x,y) for x,y in zip(a,b))
    return type(a) is type(b) and a==b

class _PinnedRun:
    def __init__(self,c,signer,script,item,initial,now):
        self.c=c; self.signer=signer; self.script=script
        self.intent,self.method,self.payload=item
        self.common={k:self.intent[k] for k in ('kind','action','epoch','token','op')}
        self.initial=copy.deepcopy(initial)
        self.now=now/1000
        self.stage='new'
        self.confirmation_deferred=False
        self.failed=False

    def load(self): return copy.deepcopy(self.initial)
    def clock(self): return self.now

    def _guard(self):
        self.c._guard()
        if self.failed: raise LedgerError('original publisher fixture failed')

    def _fail(self):
        self.failed=True
        self.c.stopped=True

    def _actual(self):
        return self.c.ledger.manual_view(self.c.pin)['state']

    def verify(self):
        with self.c.lock:
            self._guard()
            self._actual()

    def save(self,candidate):
        with self.c.lock:
            self._guard()
            try:
                if self.stage=='new':
                    expected=copy.deepcopy(self.initial)
                    for i in self.intent['ids']:
                        r=expected['manual']['records'][str(i)]
                        r.update(status='in_flight',attempts=self.intent['generation'])
                    if not _same(candidate,expected):
                        raise LedgerError('original publisher intent mismatch')
                    self.c._pin=self.c.ledger.append(self.c.pin,self.intent)
                    if not _same(candidate,self._actual()):
                        raise LedgerError('persisted intent mismatch')
                    self.stage='intent'
                elif self.stage=='outcome':
                    if not _same(candidate,self._actual()):
                        raise LedgerError('original publisher outcome mismatch')
                    self.stage='complete'
                else:
                    raise LedgerError('unexpected original publisher checkpoint')
            except BaseException:
                self._fail()
                raise

    def api(self,method,payload):
        if method=='sendMessage':
            with self.c.lock:
                self._guard()
                try:
                    if self.stage!='complete' or self.confirmation_deferred:
                        raise LedgerError('confirmation must follow durable copy outcome')
                    with self.c.ledger._tx() as cur:
                        state,_=self.c.ledger._replay(cur,self.c.pin)
                        expected=confirmation_payload(state,self.intent['op'])
                    if payload!=expected:
                        raise LedgerError('original confirmation payload mismatch')
                    self.confirmation_deferred=True
                except BaseException:
                    self._fail()
                    raise
            raise _ConfirmationDeferred('confirmation handled separately')
        try:
            with self.c.lock:
                self._guard()
                if self.stage!='intent' or method!=self.method or payload!=self.payload:
                    raise LedgerError('original publisher copy payload mismatch')
                self.c._pin=self.c.ledger.append(self.c.pin,dict(self.common,phase='expose'))
                self.stage='exposed'
                if type(self.c.ledger) is ParallelManualLedger:
                    self.c.manual_exposed=True
            # No lock held across the finite scripted response.
            out=self.script.take(method,payload)
            with self.c.lock:
                self._guard()
                if not isinstance(out,dict):
                    raise LedgerError('invalid scripted outcome')
                kind=out.get('kind')
                if kind not in ('ack','unknown','rate_limited','rejected'):
                    raise LedgerError('invalid scripted outcome kind')
                # A full successful response must be classified identically
                # by the original run_one; do not invent an ambiguous result.
                if kind=='unknown' and isinstance(out.get('receipts'),list) and len(out['receipts'])>=len(self.intent['ids']):
                    raise LedgerError('ambiguous result cannot contain complete receipt mapping')
                event=dict(self.common,phase=kind,outcome=out)
                event['signature']=self.signer.sign(evidence_body(self.c.ledger.scope,self.c.pin,event)).hex()
                self.c._pin=self.c.ledger.append(self.c.pin,event)
                self.now=self.c.ledger.inspect(self.c.pin)['clock']/1000
                self.stage='outcome'
        except BaseException:
            with self.c.lock: self._fail()
            raise
        # Only classified synthetic responses reach the legacy handler.
        if kind=='rate_limited': raise _Rejected(429,out['retry_after'])
        if kind=='rejected': raise _Rejected(400)
        ids=out['receipts']
        if not ids: raise requests.ReadTimeout('synthetic lost response')
        replies=[dict(message_id=i) for i in ids]
        return replies[0] if method=='copyMessage' else replies

def run_original_manual(c,signer,script,*,reviewed=False):
    from parallel_manual_coordinator import ParallelCoordinator
    parallel=type(c.ledger) is ParallelManualLedger
    if (reviewed is not True or type(c.ledger) not in (ManualConfirmationLedger, ParallelManualLedger)
            or (parallel and type(c) is not ParallelCoordinator)
            or type(script) is not ManualScript or not isinstance(signer,Ed25519PrivateKey)
            or signer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=
               c.ledger.public_key.public_bytes(Encoding.Raw,PublicFormat.Raw)):
        raise LedgerError('explicit isolated original publisher required')
    with c.lock:
        c._guard()
        if c.active or (parallel and c.manual_running): raise LedgerError('dispatch already active')
        item=c.ledger.next_copy(c.pin,c.token)
        if item is None: return False
        with c.ledger._tx() as cur:
            raw,_=c.ledger._replay(cur,c.pin)
            initial=copy.deepcopy(raw['manual_state'])
            now=c.ledger._now(cur)
        if parallel: c._begin_manual()
        else: c.active=True
    try:
        m=initial['manual']
        cp=_PinnedRun(c,signer,script,item,initial,now)
        publisher=ManualPublisher('unused-fixture-path',m['owner'],m['channel'],
                                  cp.api,_Rejected,clock=cp.clock,checkpoint=cp)
        result=publisher.run_one()
        with c.lock:
            cp._guard()
            if result is not True or cp.stage!='complete' or not _same(publisher.state,cp._actual()):
                raise LedgerError('original publisher did not complete exact durable outcome')
        return True
    except BaseException:
        with c.lock: c.stopped=True
        raise
    finally:
        with c.lock:
            if parallel: c._end_manual()
            else: c.active=False
