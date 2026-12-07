"""F.7c.1a bounded real scanner admission bridge, synthetic only.
The existing dispatcher is NOT wired here. Only one observation may be
accepted per transaction. No FIFO consumption or network effect authorized.
"""
import hashlib
import hmac
from pathlib import Path
import tempfile
import threading
from delta_ledger import LedgerError,canonical,sha,hex64,integer,MAX_EVENTS,MAX_TTL_MS
from postgres_checkpoint import PostgresCheckpoint,SnapshotPin
from retirement_ledger import RetirementLedger
from strict_receipt_ledger import StrictReceiptLedger
from independent_pin_witness import WitnessedRecovery
from session_state import restore,NAMES
from signal_outbox import KEY,empty,validate_outbox
from state_store import SessionCheckpoint,latest,validated

class AdmissionLedger(RetirementLedger):
    def __init__(self,connect,scope,key,supervisor_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,supervisor_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1a scanner admission',hashlib.sha256).digest()
        self.checkpoint=PostgresCheckpoint(self,synthetic_only=True)
        self.binding_key=hmac.new(self.key,b'operation binding',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F.7c.1a genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['F.7c.1a admission',self.scope,rev,previous])

    def _apply_event(self,state,event,previous):
        kind=event.get('kind')
        if kind=='checkpoint':
            if (set(event)!={'kind','at','epoch','token'}
                    or not integer(event['epoch'],1,MAX_EVENTS)
                    or not integer(event['at'],state['clock'],2**63-1-MAX_TTL_MS)
                    or not hex64(event['token']) or state['owner'] is None
                    or event['epoch']!=state['epoch']
                    or not hmac.compare_digest(event['token'],state['owner'])
                    or event['at']>=state['expiry']):
                raise LedgerError('valid unexpired admission owner required')
            state['clock']=event['at']
            return state
        if kind not in ('claim','retire','release'):
            raise LedgerError('admission-only fixture: unsupported event')
        return super()._apply_event(state,event,previous)

    def _read_pair(self,cur,pin):
        if not isinstance(pin,SnapshotPin): raise LedgerError('exact snapshot pin required')
        cur.execute('SELECT ledger_digest,snapshot_digest,blob FROM f63_candidate.snapshot WHERE scope=%s AND revision=%s',
                    (self.scope,pin.ledger.revision))
        row=cur.fetchone()
        if row is None or row[:2]!=(pin.ledger.digest,pin.digest):
            raise LedgerError('snapshot pin mismatch')
        blob=bytes(row[2])
        if sha(blob)!=pin.digest: raise LedgerError('snapshot integrity mismatch')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            restore(root,blob,self.checkpoint.key,self.checkpoint._binding(pin.ledger),pin.ledger.revision)
            self.checkpoint._anchors(root)
            return {n:latest(root/n)[:2] for n in NAMES[::2]}

    def _validate_admission(self,cur,old,new,expected):
        if old!=expected.ledger: raise LedgerError('old pin mismatch')
        before=self._read_pair(cur,expected)
        after=self._read_pair(cur,new)
        if canonical(before[NAMES[2]])!=canonical(after[NAMES[2]]):
            raise LedgerError('manual state must not change during observation admission')
        bg,b=before[NAMES[0]]
        ag,a=after[NAMES[0]]
        bq=b.pop(KEY,empty())
        aq=a.pop(KEY,None)
        validate_outbox(bq); validate_outbox(aq)
        if (ag!=bg+1 or canonical(b)!=canonical(a)
                or aq['next_id']!=bq['next_id']+1
                or len(aq['items'])!=len(bq['items'])+1
                or canonical(aq['items'][:-1])!=canonical(bq['items'])
                or aq['items'][-1]['id']!=bq['next_id']):
            raise LedgerError('only one immutable FIFO append is permitted')

    def append_checkpoint(self,root,expected,command,*,_fault=None,_prepare=None):
        if not isinstance(command,dict) or not isinstance(expected,SnapshotPin):
            raise LedgerError('exact pinned admission command required')
        if command.get('kind')!='checkpoint':
            return super().append_checkpoint(root,expected,command,_fault=_fault,_prepare=_prepare)
        def validate(cur,old,new):
            self._validate_admission(cur,old,new,expected)
        # The strict base validates checkpoint correspondence; retirement-specific
        # validation is only needed for owner changes, not FIFO admission.
        return StrictReceiptLedger.append_checkpoint(self,root,expected,command,_fault=_fault,_prepare=_prepare,_validate=validate)

class AdmissionCheckpoint:
    """Trusted single workspace writer, compatible with existing DurableOutbox.
    Failed or ambiguous write poisons this instance. No automatic retry.
    """
    def __init__(self,coordinator,root,epoch,token,*,stop,synthetic_only=False):
        if (synthetic_only is not True or not isinstance(coordinator,WitnessedRecovery)
                or not isinstance(coordinator.ledger,AdmissionLedger)
                or not integer(epoch,1,MAX_EVENTS) or not hex64(token)
                or not isinstance(stop,threading.Event)):
            raise LedgerError('explicit isolated admission binding required')
        self.coordinator=coordinator
        self.ledger=coordinator.ledger
        self.root=self.ledger._root(root).resolve()
        self.epoch=epoch
        self.token=token
        self.stop=stop
        self.failed=False
        self._lock=threading.RLock()
        self.path=self.root/NAMES[0]
        self.pin=coordinator.witness.current()
        self.local=SessionCheckpoint(self.path)
        self._guard()

    def _fail(self):
        self.failed=True
        self.stop.set()

    def _guard(self):
        if self.failed or self.stop.is_set(): raise LedgerError('admission stopped; explicit review required')
        if self.coordinator.witness.current()!=self.pin: raise LedgerError('witness changed')
        verified=self.local.verify()
        if verified[2]: raise LedgerError('local checkpoint requires repair')
        with self.ledger._tx() as cur:
            state,_=self.ledger._replay(cur,self.pin.ledger)
            actual,blob=self.ledger.checkpoint._latest(cur)
            now=self.ledger._now(cur)
            if (actual!=self.pin or state['owner'] is None or state['epoch']!=self.epoch
                    or not hmac.compare_digest(state['owner'],self.token)
                    or not state['clock']<=now<state['expiry']):
                raise LedgerError('exact active owner and snapshot required')
            if self.ledger.checkpoint._decode_anchors(actual,blob)!=self.ledger.checkpoint._anchors(self.root):
                raise LedgerError('local and durable checkpoint differ')
        if self.coordinator.witness.current()!=self.pin: raise LedgerError('witness changed during verification')
        return verified

    def verify(self):
        with self._lock:
            try: return self._guard()
            except Exception:
                self._fail()
                raise

    def load(self):
        return validated(self.verify()[1])

    def save(self,state):
        with self._lock:
            try:
                self._guard()
                self.local.save(state)
                self.pin=self.coordinator.append(self.root,dict(kind='checkpoint',epoch=self.epoch,token=self.token))
                self._guard()
            except Exception:
                self._fail()
                raise
