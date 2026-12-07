"""F.7c.1b.3c.1: verified synthetic polling, durable update admission.
No production transport, remote attestation, automatic recovery or live offsets.
A trusted single fixture caller owns the workspace and all injected responses.
"""
import hashlib
import hmac
import math
import time
import copy
import threading
from delta_ledger import LedgerError,canonical
from postgres_checkpoint import PostgresCheckpoint
from manual_integration_fixture import ManualIntegrationLedger,SyntheticManualRuntime,_sanitize
from session_state import NAMES

class ReceiverIntegrationLedger(ManualIntegrationLedger):
    record_offset=True

    def __init__(self,connect,scope,key,supervisor_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,supervisor_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3c.1 receiver admission',hashlib.sha256).digest()
        self.checkpoint=PostgresCheckpoint(self,synthetic_only=True)
        self.binding_key=hmac.new(self.key,b'operation binding',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F.7c.1b.3c.1 genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['F.7c.1b.3c.1 receiver',self.scope,rev,previous])

class SyntheticReceiver:
    """One local receiver binding. Fresh batch permits never survive restart.
    Trusted fixture transport only. No webhook changes. Offset acknowledges
    the previous durably accepted batch, not the response to the current poll.
    """
    def __init__(self,runtime,transport,*,clock=time.monotonic,synthetic_only=False):
        if (synthetic_only is not True or not isinstance(runtime,SyntheticManualRuntime)
                or not isinstance(runtime.cp.ledger,ReceiverIntegrationLedger)
                or not callable(transport) or not callable(clock)):
            raise LedgerError('explicit isolated receiver required')
        self.runtime=runtime
        self.cp=runtime.cp
        self.transport=transport
        self.clock=clock
        self._lock=threading.Lock()
        self._permit=None
        self._webhook_clear=False
        with self.cp._lock:
            if getattr(self.cp,'_receiver_bound',False):
                raise LedgerError('receiver already bound')
            runtime.verify()
            self.cp._receiver_bound=True

    def _now(self):
        n=self.clock()
        if type(n) not in (int,float) or not math.isfinite(n) or n<0:
            raise LedgerError('invalid monotonic fixture clock')
        return n

    def _guard(self):
        return self.runtime.verify()[1]

    def check_webhook(self):
        if not self._lock.acquire(blocking=False): raise LedgerError('receiver busy')
        self._permit=None
        self._webhook_clear=False
        try:
            self._guard()
            result=self.transport('getWebhookInfo',{})
            self._guard()
            if not isinstance(result,dict) or not isinstance(result.get('url'),str):
                raise LedgerError('invalid webhook response')
            self._webhook_clear=result['url']==''
            return self._webhook_clear
        except Exception:
            self.cp._fail()
            raise
        finally: self._lock.release()

    def poll(self):
        if not self._lock.acquire(blocking=False): raise LedgerError('receiver busy')
        read_timeout=False
        try:
            raw=self._guard()
            if not self._webhook_clear:
                raise LedgerError('webhook must be verified clear')
            if canonical(raw)!=canonical(self.runtime.publisher.state):
                raise LedgerError('manual publisher diverged from durable checkpoint')
            timeout=self.runtime.publisher.poll_timeout()
            if type(timeout) is not int or not 0<=timeout<=20:
                raise LedgerError('invalid polling timeout')
            payload=dict(timeout=timeout,allowed_updates=['message'])
            now=self._now()
            permit=self._permit
            self._permit=None # single use; never reuse on error or empty response
            if permit is not None:
                proof,stamp=permit
                age=now-stamp
                if 0<=age<=60:
                    if raw['manual'].get('receiver_batch')!=proof:
                        raise LedgerError('offset proof no longer matches durable batch')
                    payload['offset']=proof['next_offset']
            raw=self._guard()
            started=self._now()
            if 'offset' in payload:
                if raw['manual'].get('receiver_batch')!=proof:
                    raise LedgerError('offset proof changed before transport')
                if not 0<=started-stamp<=60: payload.pop('offset')
            try:
                updates=self.transport('getUpdates',copy.deepcopy(payload))
            except TimeoutError:
                # Timeout may acknowledge only an already-durable previous
                # batch. No permit remains. Next poll must omit offset.
                self._guard()
                read_timeout=True
                raise
            try:
                self._guard()
                if not isinstance(updates,list) or len(updates)>100:
                    raise LedgerError('invalid polling batch')
                sanitized=_sanitize(updates)
                ids=[u['update_id'] for u in sanitized]
                if len(set(ids))!=len(ids) or any(i<payload.get('offset',0) for i in ids):
                    raise LedgerError('duplicate or out-of-range update ID')
                if ids:
                    self.runtime.ingest(sanitized)
                    proof={'next_offset':max(ids)+1,'update_ids':sorted(ids)}
                    if self._guard()['manual'].get('receiver_batch')!=proof:
                        raise LedgerError('batch not independently committed')
                    elapsed=self._now()-started
                    if 0<=elapsed<=60:
                        self._permit=(copy.deepcopy(proof),started)
                return copy.deepcopy(sanitized)
            except Exception:
                self.cp._fail()
                raise
        except TimeoutError:
            # Only the explicit read-transport timeout path may remain usable.
            # All other timeouts are conservatively fatal.
            if not read_timeout: self.cp._fail()
            raise
        except Exception:
            self.cp._fail()
            raise
        finally: self._lock.release()
