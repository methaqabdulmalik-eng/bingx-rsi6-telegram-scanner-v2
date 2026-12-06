"""F.3.6 isolated runtime adapters; no production entry point or live provider.
Trusted injected transports only. Never grant ownership or replay by themselves.
"""
import math
import threading
import time
import requests
from disaster_recovery import VaultError
from dispatch_control import BotCooldownDeferred, JournalCapacityDeferred
from fenced_vault import _payload
from recovery_policy import FreshnessPolicy


class RetryDeferred(VaultError):
    def __init__(self, seconds):
        super().__init__('Durable retry cooldown active')
        self.seconds=seconds


def retry_api(session, stream, transport, rejected_type, *, freshness_policy=None, shared_cooldown=False):
    """Strict logical operation adapter preserving confirmed rejection semantics.

    Transport must be the trusted injected fake or a future audited classifier.
    Unknown exceptions remain exposed and poison the session; no automatic retry.
    """
    if stream not in ('alert','manual'):
        raise VaultError('Invalid stream')
    policy=FreshnessPolicy() if freshness_policy is None else freshness_policy
    if not isinstance(policy,FreshnessPolicy):
        raise VaultError('Invalid freshness policy')
    def guarded(method,payload=None,timeout=25):
        try:
            with session._lock:
                session._check()
                if session.stop_requested(): raise VaultError('Session stopping')
                frozen=_payload(method,payload)
                op=session.store.begin_logical(session.lease,stream,method,frozen,session.root,session._anchors,allow_retry=True, **({"shared_cooldown": True} if shared_cooldown else {}))
            session.store.gate(session.lease,op,method,frozen)
            session.store.verify_exposed(session.lease,op,method,frozen)
            with session._lock:
                session._check()
                if session.stop_requested(): raise VaultError('Session stopping before transport')
                if stream=='alert' and method=='sendMessage':
                    # Re-evaluate age after independent intent/gate commits.
                    raw=session.alert.verify()[1]
                    from operation_identity import alert_text
                    matches=[r for r in raw.get('deliveries',{}).values()
                             if r['destinations'].get(str(frozen['chat_id']),{}).get('status')=='in_flight'
                             and alert_text(r)==frozen['text']]
                    if len(matches)!=1: raise VaultError('Alert intent changed before transport')
                    policy.check(matches[0]['snapshot'],matches[0]['session'])
                # The final checkpoint/freshness verification itself can consume the lease.
                session.store.verify_exposed(session.lease,op,method,frozen)
                if session.stop_requested(): raise VaultError('Session stopping before transport')
        except (BotCooldownDeferred, JournalCapacityDeferred):
            raise  # no durable intent or transport started
        except RetryDeferred as exc:
            # Internal deferral: no request was made. Preserve caller's pending state.
            raise rejected_type(429,exc.seconds) from None
        except Exception as exc:
            with session._lock: session._fail()
            raise VaultError("Guard failed before transport; review required") from exc
        try:
            result=transport(method,frozen)
        except (rejected_type, requests.exceptions.ConnectTimeout) as exc:
            try:
                code=exc.code if isinstance(exc,rejected_type) else 0
                delay=exc.retry_after if isinstance(exc,rejected_type) else 0
                delay=session.store.record_rejection(session.lease,op,code=code,retry_after=delay, **({"shared_cooldown": True} if shared_cooldown else {}))
            except Exception as save_exc:
                with session._lock: session._fail()
                raise VaultError("Rejection evidence not confirmed") from save_exc
            # Preserve original type for P11 connection backoff; explicit rejection
            # receives at least the independently persisted cooldown.
            if isinstance(exc,rejected_type): raise rejected_type(code,delay) from None
            raise
        except (BotCooldownDeferred, JournalCapacityDeferred) as exc:
            # A transport cannot attest a pre-admission deferral; effect unknown.
            with session._lock: session._fail()
            raise VaultError('Unexpected admission exception from transport') from exc
        except Exception:
            with session._lock: session._fail()
            raise
        try:
            session.store.acknowledge(session.lease,op,result)
            return result
        except Exception as exc:
            with session._lock: session._fail()
            raise VaultError("Acknowledgement not confirmed") from exc
    return guarded


class FencedReceiver:
    """One polling worker, exact fresh batch permit, no durable offset replay.

    A poll with offset acknowledges prior updates, not its returned batch.
    After restart/empty batch/lost response use no offset (safe redelivery).
    Store only numeric update identifiers in the mirrored manual checkpoint.
    No webhook mutation or negative/arbitrary offsets.
    """
    def __init__(self,session,transport,*,clock=time.monotonic,read_rejected_type=None):
        self.session,self.transport,self.clock=session,transport,clock
        self.read_rejected_type=read_rejected_type
        self._lock=threading.Lock()
        self._permit=None
        self._webhook_clear=False
        # A second receiver in the same trusted adapter is forbidden.
        with session._lock:
            if getattr(session,'_receiver_bound',False): raise VaultError('Receiver already bound')
            try:
                session._check()
                self.token=session.store.register_receiver(session.lease,session.root,session._anchors)
            except Exception:
                session._fail()
                raise
            session._receiver_bound=True

    def _check(self, proof=None, *, admission=False):
        self.session._check()
        if self.session.stop_requested(): raise VaultError('Receiver stopping')
        self.session.store.verify_receiver(self.session.lease,self.token,self.session.root,self.session._anchors,proof=proof, **({"shared_cooldown": True} if admission and self.read_rejected_type is not None else {}))

    def _read_transport(self, method, payload):
        if self.read_rejected_type is None:
            return self.transport(method,payload)
        try:
            return self.transport(method,payload)
        except self.read_rejected_type as exc:
            if exc.status==429:
                try:
                    self.session.store.record_read_rate_limit(self.session.lease,exc.retry_after)
                except Exception as save_exc:
                    with self.session._lock: self.session._fail()
                    raise VaultError('Read cooldown not confirmed') from save_exc
            raise

    def check_webhook(self):
        if not self._lock.acquire(blocking=False): raise VaultError('Receiver busy')
        try:
            self._webhook_clear=False
            self._permit=None  # supervised worker restart must fetch afresh
            try:
                with self.session._lock:
                    self._check(admission=True)
                    if self.session.stop_requested(): raise VaultError('Receiver stopping before webhook read')
            except BotCooldownDeferred as exc:
                raise self.read_rejected_type(429,exc.seconds) from None
            except Exception as exc:
                with self.session._lock: self.session._fail()
                raise VaultError('Webhook guard failed') from exc
            result=self._read_transport('getWebhookInfo',{})
            try:
                with self.session._lock: self._check()
                if not isinstance(result,dict) or not isinstance(result.get('url'),str):
                    raise VaultError('Invalid webhook status')
            except Exception as exc:
                with self.session._lock: self.session._fail()
                raise VaultError('Webhook response not safely verified') from exc
            self._webhook_clear=result['url']==''
            return self._webhook_clear
        finally: self._lock.release()

    def poll(self,publisher):
        if not self._lock.acquire(blocking=False): raise VaultError('Receiver busy')
        try:
            try:
                with self.session._lock:
                    self._check()
                    if not self._webhook_clear: raise VaultError('Webhook not verified clear')
                    if publisher.checkpoint is not self.session.manual:
                        raise VaultError('Receiver checkpoint not mirrored')
                    timeout=publisher.poll_timeout()
                    if type(timeout) is not int or not 0<=timeout<=20: raise VaultError('Invalid polling timeout')
                    payload={'timeout':timeout,'allowed_updates':['message']}
                    if self._permit is not None:
                        proof,stamp=self._permit
                        age=self.clock()-stamp
                        if math.isfinite(age) and 0<=age<=60:
                            self._check(proof)
                            age=self.clock()-stamp
                            if math.isfinite(age) and 0<=age<=60:
                                payload['offset']=proof['next_offset']
                    self._permit=None # never reuse an old permit after error/empty/restart
                    started=self.clock()
                    self._check(proof if 'offset' in payload else None, admission=True)
                    if 'offset' in payload:
                        age=self.clock()-stamp
                        if not math.isfinite(age) or not 0<=age<=60:
                            payload.pop('offset')
                    if self.session.stop_requested(): raise VaultError('Receiver stopping before poll')
            except BotCooldownDeferred as exc:
                raise self.read_rejected_type(429,exc.seconds) from None
            except Exception as exc:
                with self.session._lock: self.session._fail()
                raise VaultError('Receiver guard failed before poll') from exc
            # Only transport exceptions are allowed to retain network classification.
            updates=self._read_transport('getUpdates',payload)
            try:
                with self.session._lock:
                    self._check()
                    if (not isinstance(updates,list) or len(updates)>100
                            or any(not isinstance(u,dict) or type(u.get('update_id')) is not int
                                   or not 0<u['update_id']<2**63-1
                                   or u['update_id']<payload.get('offset',0) for u in updates)):
                        raise VaultError('Invalid polling batch')
                    ids=[u['update_id'] for u in updates]
                    if len(ids)!=len(set(ids)): raise VaultError('Duplicate update identifier in batch')
                    if updates:
                        publisher.ingest(updates,record_offset=True)
                        proof=self.session.manual.verify()[1]['manual']['receiver_batch']
                        if proof != {'next_offset':max(ids)+1,'update_ids':sorted(ids)}:
                            raise VaultError('Batch not independently committed')
                        self._permit=(proof,started)
            except Exception as exc:
                with self.session._lock: self.session._fail()
                raise VaultError('Receiver batch not safely accepted') from exc
            return updates
        finally: self._lock.release()


class IsolatedRuntime:
    """Explicit finite-session harness dependencies; never selected by main.

    Caller supplies synthetic transport and synthetic market fixtures, owns the
    workspace lock and uses shared stop events. No provider selection here.
    """
    def __init__(self,session,transport,rejected_type,*,isolate_stale=False,pressure_limit=None,shared_cooldown=False,read_rejected_type=None,journal_reserve=None,protect_journal=False,atomic_fifo_completion=False):
        if type(isolate_stale) is not bool: raise ValueError('Explicit isolation flag required')
        if type(shared_cooldown) is not bool or (shared_cooldown and read_rejected_type is None):
            raise ValueError('Shared cooldown requires explicit read rejection classifier')
        from signal_outbox import MAX_ITEMS
        if pressure_limit is not None and (type(pressure_limit) is not int or not 1<=pressure_limit<=MAX_ITEMS):
            raise ValueError('Invalid pressure limit')
        from fenced_vault import MAX_JOURNAL
        if journal_reserve is not None and (pressure_limit is None or type(journal_reserve) is not int
                or not 0<=journal_reserve<=MAX_JOURNAL-4):
            raise ValueError('Journal reserve requires bounded queue admission')
        if type(protect_journal) is not bool or (protect_journal and journal_reserve is None):
            raise ValueError('Protected journal requires explicit reserve')
        if type(atomic_fifo_completion) is not bool or (atomic_fifo_completion and not protect_journal):
            raise ValueError('Atomic FIFO completion requires protected journal')
        self.atomic_fifo_completion=atomic_fifo_completion
        self.protect_journal=protect_journal
        if protect_journal:
            try:
                with session._lock:
                    session._check()
                    if session.stop_requested(): raise VaultError('Session stopping')
                    if not session.store.reserve_alert_capacity(session.lease,0,manual_floor=journal_reserve):
                        raise VaultError('Insufficient journal capacity for protected runtime')
            except Exception:
                with session._lock: session._fail()
                raise
        self.journal_reserve=journal_reserve
        self.pressure_limit=pressure_limit
        self.shared_cooldown=shared_cooldown
        self.isolate_stale=isolate_stale
        self.session=session
        self._transport,self._rejected_type=transport,rejected_type
        self.alert_api=retry_api(session,'alert',transport,rejected_type,shared_cooldown=shared_cooldown)
        self.manual_api=retry_api(session,'manual',transport,rejected_type,shared_cooldown=shared_cooldown)
        self.receiver=FencedReceiver(session,transport,read_rejected_type=read_rejected_type if shared_cooldown else None)

    def journal_admit(self, observations):
        """Budget up to two sends plus two edits per observation.

        Legacy mode is advisory. Explicit protected mode reserves aggregate
        rows in the vault transaction, not a per-observation ticket.
        """
        if type(observations) is not int or observations < 0:
            raise ValueError('Invalid observation count')
        if self.protect_journal:
            try:
                with self.session._lock:
                    self.session._check()
                    if self.session.stop_requested(): raise VaultError('Session stopping')
                    return self.session.store.reserve_alert_capacity(self.session.lease,4*observations,manual_floor=self.journal_reserve)
            except Exception:
                with self.session._lock: self.session._fail()
                raise
        return self.session.store.journal_remaining(self.session.lease)>=4*observations+self.journal_reserve

    def prepare_replay(self, observations):
        if self.protect_journal and not self.journal_admit(observations):
            with self.session._lock: self.session._fail()
            raise VaultError('Insufficient protected capacity for accepted FIFO replay')

    def bind_freshness(self, policy):
        """Bind the same configured scanner policy before starting the harness."""
        self.alert_api=retry_api(self.session,'alert',self._transport,self._rejected_type,freshness_policy=policy,shared_cooldown=self.shared_cooldown)
