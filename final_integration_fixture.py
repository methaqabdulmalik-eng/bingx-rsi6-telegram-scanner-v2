"""F.7-FINAL: bounded integrated synthetic candidate, not a production adapter.
A separately trusted fixture signer attests a specific 429 with no effect.
No network authentication, retry on ambiguous outcome, or automatic takeover.
"""
import copy
import hashlib
import hmac
import json
import time
from datetime import datetime,timezone
from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey,Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from delta_ledger import LedgerError,canonical,hex64,integer,MAX_EVENTS,MAX_TOTAL_BYTES,MAX_TTL_MS
from postgres_checkpoint import PostgresCheckpoint,SnapshotPin
from zone_integration_fixture import ZoneIntegrationLedger
from admission_checkpoint import AdmissionCheckpoint,AdmissionLedger
from strict_receipt_ledger import StrictReceiptLedger
from owned_checkpoint_ledger import MAX_SNAPSHOT_TOTAL
from recovery_policy import age_seconds,CANDIDATE_MAX_AGE
from signal_outbox import KEY
from session_state import NAMES
from fenced_vault import _payload

MAX_RETRIES=1
MAX_RETRY_SECONDS=5

def _pin(pin):
    return [pin.ledger.revision,pin.ledger.digest,pin.digest]

@dataclass(frozen=True)
class FixtureRejection:
    body: bytes
    signature: bytes

def sign_rejection(signer,scope,epoch,pin,op,payload_sha,attempt,retry_after):
    if not isinstance(signer,Ed25519PrivateKey) or not isinstance(pin,SnapshotPin):
        raise LedgerError('trusted fixture signer and exact pin required')
    body=canonical(dict(version=1,domain='F.7-FINAL/rejection',scope=scope,epoch=epoch,
                        pin=_pin(pin),op=op,payload_sha=payload_sha,attempt=attempt,
                        code=429,retry_after=retry_after,no_effect=True))
    return FixtureRejection(body,signer.sign(body))

class FinalFixtureLedger(ZoneIntegrationLedger):
    def __init__(self,connect,scope,key,supervisor_key,rejection_key,*,synthetic_only=False):
        if not isinstance(rejection_key,Ed25519PublicKey):
            raise LedgerError('separate synthetic rejection authority required')
        if rejection_key.public_bytes(Encoding.Raw,PublicFormat.Raw)==supervisor_key.public_bytes(Encoding.Raw,PublicFormat.Raw):
            raise LedgerError('separate rejection and supervisor keys required')
        super().__init__(connect,scope,key,supervisor_key,synthetic_only=synthetic_only)
        self.rejection_key=rejection_key
        self.key=hmac.new(self.key,b'F.7-FINAL bounded fixture'+rejection_key.public_bytes(Encoding.Raw,PublicFormat.Raw),hashlib.sha256).digest()
        self.checkpoint=PostgresCheckpoint(self,synthetic_only=True)
        self.binding_key=hmac.new(self.key,b'operation binding',hashlib.sha256).digest()
    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F.7-FINAL genesis',self.scope]),hashlib.sha256).hexdigest()
    def _aad(self,rev,previous):
        return canonical(['F.7-FINAL bounded fixture',self.scope,rev,previous])
    def _proof(self,event,previous,row):
        try:
            proof=event['proof']
            if set(proof)!={'body','signature'} or len(proof['body'])>4096 or len(proof['signature'])!=128:
                raise LedgerError('invalid rejection proof bounds')
            raw=bytes.fromhex(proof['body']); sig=bytes.fromhex(proof['signature'])
            if raw.hex()!=proof['body'] or sig.hex()!=proof['signature']:
                raise LedgerError('noncanonical rejection proof')
            self.rejection_key.verify(sig,raw)
            b=json.loads(raw)
            expected=dict(version=1,domain='F.7-FINAL/rejection',scope=self.scope,epoch=event['epoch'],
                          pin=b['pin'],op=event['op'],payload_sha=row['payload_sha'],
                          attempt=row.get('retry_count',0)+1,code=429,retry_after=b['retry_after'],no_effect=True)
            if (canonical(b)!=raw or canonical(b)!=canonical(expected)
                    or not isinstance(b['pin'],list) or len(b['pin'])!=3
                    or b['pin'][:2]!=[previous.revision,previous.digest] or not hex64(b['pin'][2])
                    or not integer(b['retry_after'],1,MAX_RETRY_SECONDS)
                    or not integer(b['attempt'],1,MAX_RETRIES)):
                raise LedgerError('rejection proof binding mismatch')
            return b
        except Exception as exc: raise LedgerError('signed rejection evidence rejected') from exc
    def _apply_event(self,state,event,previous):
        kind=event.get('kind')
        if kind=='retry_rejected':
            if set(event)!={'kind','at','epoch','token','op','proof'} or not hex64(event['op']):
                raise LedgerError('invalid retry event')
            row=state['operations'].get(event['op'],{})
            if row.get('status')!='exposed' or row.get('epoch')!=event['epoch']:
                raise LedgerError('only exposed operation with rejection evidence eligible')
            b=self._proof(event,previous,row)
            AdmissionLedger._apply_event(self,state,dict(kind='checkpoint',at=event['at'],epoch=event['epoch'],token=event['token']),previous)
            row.update(status='intent',retry_count=b['attempt'],retry_not_before=event['at']+b['retry_after']*1000)
            return state
        if kind=='expose':
            row=state['operations'].get(event.get('op'),{})
            if event.get('at',0)<row.get('retry_not_before',0):
                raise LedgerError('retry cooldown not elapsed')
        return super()._apply_event(state,event,previous)
    def append_checkpoint(self,root,expected,command,*,_fault=None,_prepare=None):
        if not isinstance(command,dict) or not isinstance(expected,SnapshotPin):
            raise LedgerError('exact pinned final fixture command required')
        cmd=json.loads(canonical(command))
        if cmd.get('kind')!='retry_rejected':
            return super().append_checkpoint(root,expected,cmd,_fault=_fault,_prepare=_prepare)
        with self._tx() as cur:
            state,_=self._replay(cur,expected.ledger)
            row=self._journal(cur,state).get(cmd.get('op'),{})
            if row.get('identity',{}).get('kind') not in ('alert','manual'):
                raise LedgerError('only original alert or manual copy may retry')
            b=self._proof(cmd,expected.ledger,state['operations'][cmd['op']])
            if b['pin']!=_pin(expected): raise LedgerError('exact snapshot proof required')
        def validate(cur,old,new):
            if old!=expected.ledger or canonical(self._read_pair(cur,expected))!=canonical(self._read_pair(cur,new)):
                raise LedgerError('retry authorization cannot mutate checkpoint')
        return StrictReceiptLedger.append_checkpoint(self,root,expected,cmd,_fault=_fault,_prepare=_prepare,_validate=validate)

def usage_report(cp):
    """Authenticated same-scope payload-byte counts, NOT billed DB size or quota."""
    if not isinstance(cp,AdmissionCheckpoint) or not isinstance(cp.ledger,FinalFixtureLedger):
        raise LedgerError('final fixture required')
    if type(cp.ledger.checkpoint) is not PostgresCheckpoint:
        raise LedgerError('use format-specific inventory')
    with cp._lock:
        cp._guard()
        v=cp.ledger
        with v._tx() as cur:
            state,event_bytes=v._replay(cur,cp.pin.ledger)
            cur.execute('SELECT count(*),COALESCE(sum(octet_length(blob)),0) FROM f63_candidate.snapshot WHERE scope=%s',(v.scope,))
            snapshots,snapshot_bytes=cur.fetchone()
            cur.execute('SELECT count(*),COALESCE(sum(octet_length(blob)),0) FROM f63_candidate.operation_binding WHERE scope=%s',(v.scope,))
            bindings,binding_bytes=cur.fetchone()
            if snapshots!=cp.pin.ledger.revision+1 or bindings!=len(state['operations']):
                raise LedgerError('storage inventory mismatch')
            result=dict(revision=cp.pin.ledger.revision,events=cp.pin.ledger.revision,
                        event_bytes=event_bytes,snapshots=snapshots,snapshot_bytes=snapshot_bytes,
                        bindings=bindings,binding_bytes=binding_bytes,
                        snapshot_limit=MAX_SNAPSHOT_TOTAL,event_limit=MAX_EVENTS,event_byte_limit=MAX_TOTAL_BYTES)
        if cp.coordinator.witness.current()!=cp.pin: raise LedgerError('witness changed during measurement')
        result['near_capacity']=any((result[k]*5>=result[lim]*4) for k,lim in (
            ('events','event_limit'),('event_bytes','event_byte_limit'),('snapshot_bytes','snapshot_limit')))
        return result

class VerifiedRetryTransport:
    """Wrap an injected fake API. A signed rejection is NOT a Telegram result.
    Only one same-logical-operation re-exposure after confirmed no-effect 429.
    """
    def __init__(self,cp,transport,*,synthetic_only=False):
        if synthetic_only is not True or not isinstance(cp,AdmissionCheckpoint) or not isinstance(cp.ledger,FinalFixtureLedger) or not callable(transport):
            raise LedgerError('explicit synthetic retry fixture required')
        self.cp=cp; self.transport=transport
    def _guard(self,op,method,p):
        cp=self.cp
        with cp._lock:
            raw=cp._guard()[1]
            with cp.ledger._tx() as cur:
                state,_=cp.ledger._replay(cur,cp.pin.ledger)
                journal=cp.ledger._journal(cur,state)
                matches=[k for k,r in journal.items() if r['status']=='exposed' and r['method']==method and canonical(r['payload'])==canonical(p)]
                if len(matches)!=1 or op is not None and op!=matches[0]: raise LedgerError('exact exposed logical operation required')
                op=matches[0]; row=journal[op]
                if row['identity']['kind']=='alert':
                    q=raw.get(KEY,{}).get('items',[])
                    if not q or age_seconds(q[0]['snapshot'],q[0]['session'],now=datetime.fromtimestamp(cp.ledger._now(cur)/1000,timezone.utc),monotonic=time.monotonic())>CANDIDATE_MAX_AGE:
                        raise LedgerError('retry observation expired')
                return op,row
    def __call__(self,method,payload):
        cp=self.cp
        transport_timeout=False
        try:
            p=_payload(method,payload)
            op,row=self._guard(None,method,p)
            try:
                response=self.transport(method,copy.deepcopy(p))
            except TimeoutError:
                self._guard(op,method,p)
                transport_timeout=True
                raise
            if not isinstance(response,FixtureRejection): return response
            if row['identity']['kind'] not in ('alert','manual'):
                raise LedgerError('optional effect rejection requires review')
            proof=dict(body=response.body.hex(),signature=response.signature.hex())
            with cp._lock:
                cp._guard()
                cp.pin=cp.coordinator.append(cp.root,dict(kind='retry_rejected',epoch=cp.epoch,token=cp.token,op=op,proof=proof))
                cp._guard()
                state=cp.ledger.inspect(cp.pin.ledger)
                not_before=state['operations'][op]['retry_not_before']
            # Wait only inside bounded synthetic fixture. Provider clock is
            # checked again in the append transaction; never retry on timeout.
            deadline=time.monotonic()+MAX_RETRY_SECONDS+1
            while True:
                if time.monotonic()>deadline: raise LedgerError('retry cooldown clock did not advance')
                cp.verify()
                with cp.ledger._tx() as cur: remaining=not_before-cp.ledger._now(cur)
                if remaining<=0: break
                if remaining>MAX_RETRY_SECONDS*1000: raise LedgerError('unexpected cooldown')
                if cp.stop.wait(min(remaining/1000,0.25)): raise LedgerError('retry interrupted')
            with cp._lock:
                cp._guard()
                if row['identity']['kind']=='alert':
                    q=cp.local.verify()[1][KEY]['items']
                    if not q or age_seconds(q[0]['snapshot'],q[0]['session'],now=datetime.now(timezone.utc),monotonic=time.monotonic())>CANDIDATE_MAX_AGE:
                        raise LedgerError('retry observation expired')
                cp.pin=cp.coordinator.append(cp.root,dict(kind='expose',epoch=cp.epoch,token=cp.token,op=op))
                cp._guard()
            self._guard(op,method,p)
            try:
                response=self.transport(method,copy.deepcopy(p))
            except TimeoutError:
                self._guard(op,method,p)
                transport_timeout=True
                raise
            if isinstance(response,FixtureRejection):
                # No second retry; retain unresolved exposure, not a fake ACK.
                raise LedgerError('bounded retry exhausted')
            return response
        except TimeoutError:
            # Original alert dispatcher may attempt the other destination.
            # Never retry an ambiguous effect; storage errors still stop all.
            if not transport_timeout: cp._fail()
            raise
        except Exception:
            cp._fail()
            raise
