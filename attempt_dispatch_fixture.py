"""F.7c.1b.3b.2a: real scanner sender with a scripted, NO-network transport.
Fresh synthetic episode only. No FIFO changes, live sends, or owner takeover.
Timing edits are explicitly deferred; their durable integration is separate.
"""
import copy
import threading
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import requests
from attempt_postgres_ledger import AttemptPostgresLedger, evidence_body
from attempt_replay import operation_id, OUTCOMES
from cooldown_attempt_ledger import CooldownAttemptLedger
from fifo_attempt_ledger import FifoAttemptLedger
from sequential_fifo_ledger import SequentialFifoLedger
from zone_fifo_ledger import ZoneFifoLedger
from dynamic_fifo_ledger import DynamicFifoLedger
from quarantine_fifo_ledger import QuarantineFifoLedger
from reviewed_quarantine_ledger import ReviewedQuarantineLedger
from timing_edit_ledger import TimingEditLedger,edit_id
from manual_admission_ledger import ManualAdmissionLedger
from manual_copy_ledger import ManualCopyLedger
from manual_confirmation_ledger import ManualConfirmationLedger
from parallel_manual_ledger import ParallelManualLedger
from dispatch_control import BotCooldownDeferred
from delta_ledger import LedgerError, canonical, sha, integer
from delivery_state import restore_fields, normalize_records, SESSION_ID
from operation_identity import episode, alert_text


class _EditDeferred(RuntimeError):
    pass


class _CooldownStop(RuntimeError):
    """Stop this pass before a new intent; no exposure was made."""
    pass


class ScriptedTransport:
    """Finite synthetic responses. Never calls a network library."""
    def __init__(self, responses, *, edits=None):
        self.responses=copy.deepcopy(responses)
        self.calls=[]
        self.edits=copy.deepcopy(edits or {})
        self.edit_calls=[]

    def take_edit(self,payload):
        self.edit_calls.append(copy.deepcopy(payload))
        rows=self.edits.get(payload['chat_id'],[])
        if not rows: raise LedgerError('missing scripted edit result')
        return rows.pop(0)

    def take(self, payload):
        dest=payload['chat_id']
        self.calls.append(copy.deepcopy(payload))
        rows=self.responses.get(dest,[])
        if not rows:
            raise LedgerError('missing scripted outcome')
        row=rows.pop(0)
        if not isinstance(row,dict):
            raise LedgerError('invalid scripted outcome')
        kind=row.get('kind')
        if kind=='ack' and set(row)=={'kind','message_id'} and integer(row['message_id'],1,2**63-1):
            return row
        if kind=='unknown' and set(row)=={'kind'}:
            return row
        if kind=='confirmed_rejection' and set(row)=={'kind','retry_after'} and integer(row['retry_after'],1,86400):
            return row
        raise LedgerError('invalid scripted outcome')


class SyntheticAttemptDispatch:
    def __init__(self, ledger, pin, signer, record, transport, *, reviewed=False, synthetic_only=False):
        if (reviewed is not True or synthetic_only is not True
                or type(ledger) not in (AttemptPostgresLedger, CooldownAttemptLedger, FifoAttemptLedger, SequentialFifoLedger, ZoneFifoLedger, DynamicFifoLedger, QuarantineFifoLedger, ReviewedQuarantineLedger, TimingEditLedger, ManualAdmissionLedger, ManualCopyLedger, ManualConfirmationLedger, ParallelManualLedger)
                or not isinstance(signer,Ed25519PrivateKey)
                or type(transport) is not ScriptedTransport):
            raise LedgerError('explicit fixture binding required')
        if signer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=ledger.public_key.public_bytes(Encoding.Raw,PublicFormat.Raw):
            raise LedgerError('fixture signer mismatch')
        self.ledger=ledger; self.pin=pin; self.signer=signer; self.transport=transport
        self.failed=False; self.lock=threading.Lock(); self.deferred_edits=[]
        self.record=copy.deepcopy(record)
        fields=restore_fields(self.record)
        key=fields['symbol']+'|'+fields['timeframe']
        normalize_records({key:self.record},normalize=False)
        if (self.record['session']!=SESSION_ID or fields['timeframe']!='1h'
                or fields['symbol'].upper()=='RATS-USDT'
                or not ((fields['direction'].lower()=='long' and 0<=fields['rsi']<=5)
                        or (fields['direction'].lower()=='short' and 98<=fields['rsi']<=100))
                or len(self.record['destinations'])!=2
                or any(v!={'status':'pending'} for v in self.record['destinations'].values())):
            raise LedgerError('fresh exact qualifying observation required')
        self.payloads={d:dict(chat_id=d,text=alert_text(self.record),parse_mode='HTML')
                       for d in self.record['destinations']}
        self.hashes={d:sha(canonical(p)) for d,p in self.payloads.items()}
        self.fields=fields
        self._state()

    def _state(self):
        if self.failed: raise LedgerError('fixture stopped; review required')
        try:
            with self.ledger._tx() as cur:
                raw,_=self.ledger._replay(cur,self.pin)
                s=raw.get('attempt_state')
                now=self.ledger._now(cur)
                if (s is None or raw['owner'] is None or not raw['clock']<=now<raw['expiry']
                        or s.episode!=episode(self.record)
                        or {d.chat:d.payload_sha for d in s.destinations}!=self.hashes):
                    raise LedgerError('exact active episode and payload required')
                return s,now
        except Exception:
            self.failed=True
            raise

    def _event(self, kind, dest, *, evidence=None, **extra):
        try:
            s,_=self._state()
            d=next(d for d in s.destinations if d.chat==dest)
            gen=d.generation+(kind=='intent')
            cmd=dict(kind='checkpoint',action='attempt',epoch=s.epoch,token=s.owner,
                     event_kind=kind,destination=dest,generation=gen,
                     operation=operation_id(s,d,gen),payload_sha=d.payload_sha,**extra)
            if kind in OUTCOMES:
                cmd['evidence']=sha(canonical(evidence))
                cmd['signature']=self.signer.sign(evidence_body(self.ledger.scope,self.pin,cmd)).hex()
            self.pin=self.ledger.append(self.pin,cmd)
        except Exception:
            self.failed=True
            raise

    def _destination(self,dest):
        s,_=self._state()
        return next(d for d in s.destinations if d.chat==dest)

    def _bot_ready(self):
        if type(self.ledger) not in (CooldownAttemptLedger, FifoAttemptLedger, SequentialFifoLedger, ZoneFifoLedger, DynamicFifoLedger, QuarantineFifoLedger, ReviewedQuarantineLedger, TimingEditLedger, ManualAdmissionLedger, ManualCopyLedger, ManualConfirmationLedger, ParallelManualLedger):
            return True
        if self.failed:
            raise LedgerError('fixture stopped; review required')
        try:
            with self.ledger._tx() as cur:
                raw,_=self.ledger._replay(cur,self.pin)
                now=self.ledger._now(cur)
                if raw['owner'] is None or not raw['clock']<=now<raw['expiry']:
                    raise LedgerError('exact active owner required')
                return now>=raw.get('bot_retry_at_ms',0)
        except Exception:
            self.failed=True
            raise

    def _edit_event(self,phase,dest,**extra):
        try:
            s,_=self._state()
            d=next(d for d in s.destinations if d.chat==dest)
            cmd=dict(kind='checkpoint',action='timing_edit',epoch=s.epoch,token=s.owner,
                     phase=phase,parent=d.operation,edit=edit_id(self.ledger.scope,d.operation),chat=dest,**extra)
            if phase in OUTCOMES:
                cmd['signature']=self.signer.sign(evidence_body(self.ledger.scope,self.pin,cmd)).hex()
            self.pin=self.ledger.append(self.pin,cmd)
        except Exception:
            self.failed=True
            raise

    def _timing_edit(self,dest,payload):
        if type(self.ledger) not in (TimingEditLedger, ManualAdmissionLedger, ManualCopyLedger, ManualConfirmationLedger, ParallelManualLedger):
            self.deferred_edits.append((dest,payload['message_id']))
            raise _EditDeferred('synthetic edit deliberately not performed')
        self._edit_event('intent',dest,payload=payload)
        if not self._bot_ready() or not self.transport.edits.get(dest):
            self._edit_event('deferred',dest)
            self.deferred_edits.append((dest,payload['message_id']))
            raise _EditDeferred('synthetic edit deferred without exposure')
        self._edit_event('expose',dest)
        self._state()
        row=self.transport.take_edit(payload)
        self._edit_event(row['kind'],dest,outcome=row)
        if row['kind']=='ack': return {'message_id':row['message_id']}
        raise _EditDeferred('synthetic edit not acknowledged')

    def _inspect(self):
        return self.ledger.inspect(self.pin)

    def run(self):
        # Import the actual legacy sender, not an alternate formatter.
        import scanner
        if not self.lock.acquire(blocking=False):
            raise LedgerError('fixture dispatch already active')
        try:
            s,now=self._state()
            order=[str(scanner.TELEGRAM_CHAT_ID),str(scanner.TELEGRAM_CHANNEL_ID)]
            if len(set(order))!=2 or set(order)!=set(self.payloads):
                raise LedgerError('scanner destination configuration mismatch')
            active=[d for d in order if any(x.chat==d and x.attempt.phase=='pending'
                    and now>=x.attempt.retry_at_ms for x in s.destinations)]
            if not active or not self._bot_ready():
                return self._inspect()

            def on_delivery(dest,status,*,message_id=None,retry_after=0):
                if status=='in_flight':
                    if not self._bot_ready():
                        raise _CooldownStop('shared synthetic 429 cooldown')
                    self._event('intent',dest)
                    return
                a=self._destination(dest).attempt
                if status=='pending' and a.phase=='intent':
                    self._event('cancel_before_exposure',dest)
                    return
                if status=='pending' and a.phase in ('pending','exhausted'):
                    return
                if status=='uncertain' and a.phase=='uncertain':
                    return
                if status=='acknowledged' and a.phase=='acknowledged' and a.message_id==message_id:
                    return
                self.failed=True
                raise LedgerError('callback disagrees with durable outcome')

            def api(method,payload=None,timeout=25):
                try:
                    dest=payload['chat_id']
                    if method=='editMessageText':
                        a=self._destination(dest).attempt
                        if a.phase!='acknowledged' or a.message_id!=payload.get('message_id'):
                            raise LedgerError('edit target mismatch')
                        return self._timing_edit(dest,payload)
                    if method!='sendMessage' or payload!=self.payloads[dest]:
                        raise LedgerError('frozen initial payload mismatch')
                    self._event('expose',dest)
                    self._state()
                    row=self.transport.take(payload)
                    proof=dict(method=method,payload=payload,outcome=row)
                    if row['kind']=='ack':
                        self._event('ack',dest,evidence=proof,message_id=row['message_id'])
                        return {'message_id':row['message_id']}
                    if row['kind']=='confirmed_rejection':
                        self._event('confirmed_rejection',dest,evidence=proof,
                                    retry_after_ms=row['retry_after']*1000)
                    else:
                        self._event('unknown',dest,evidence=proof)
                except (_EditDeferred, BotCooldownDeferred):
                    raise
                except Exception:
                    self.failed=True
                    raise
                # Legacy sender classifies these synthetic exceptions and continues.
                if row['kind']=='confirmed_rejection':
                    raise scanner.TelegramRejected(429,row['retry_after'])
                raise requests.ReadTimeout('synthetic lost response')

            try:
                scanner.send_telegram_alert(**self.fields,destinations=active,
                                            on_delivery=on_delivery,api=api)
            except _CooldownStop:
                self._state()
            except RuntimeError as exc:
                if str(exc)!='RSI alert not acknowledged by all destinations':
                    raise
                self._state()  # Never swallow a storage or ownership failure.
            self._state()
            return self._inspect()
        except Exception:
            self.failed=True
            raise
        finally:
            self.lock.release()
