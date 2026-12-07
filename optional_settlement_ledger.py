"""F.7c.1b.3a fresh-scope reviewed settlement of acknowledged initial sends.
Optional edits may be absent, unexposed, uncertain or acknowledged.
All evidence is retained; no automatic resume, retry, retirement or live transport.
This is a bounded synthetic candidate, not a full scanner integration.
"""
import copy
import hashlib
import hmac
import json
from pathlib import Path
import tempfile
from delta_ledger import LedgerError,Pin,canonical,hex64,integer,MAX_EVENTS,MAX_TTL_MS
from postgres_checkpoint import PostgresCheckpoint,SnapshotPin
from alert_dispatch_fixture import AlertDispatchLedger,_head,_alert_identity
from admission_checkpoint import AdmissionCheckpoint
from strict_receipt_ledger import StrictReceiptLedger,_verify,_checkpoints
from operation_identity import operation_id
from optional_operation_outcome import optional_outcome
from session_state import restore,NAMES
from signal_outbox import KEY,MAX_ID

def _complete_plan(scope,state,manual,journal):
    entry,key,record,dests=_head(state,manual)
    if key not in state.get('deliveries',{}):
        raise LedgerError('persisted delivery required')
    ops=[]
    for dest in dests:
        ack=record['destinations'][dest]
        identity=_alert_identity(key,record,dest)
        parent=operation_id(scope,identity)
        edit=operation_id(scope,dict(kind='edit',parent=parent,destination=dest))
        if ack.get('status')!='acknowledged':
            raise LedgerError('both initial receipts required')
        row=journal.get(parent,{})
        if (row.get('status') not in ('ack','acknowledged')
                or row.get('receipts')!=[ack['message_id']]
                or row.get('identity')!=identity
                or row.get('stream')!='alert' or row.get('method')!='sendMessage'):
            raise LedgerError('exact initial send receipts required')
        ops.append(parent)
        if edit in journal:
            optional_outcome(scope,journal,edit)
            ops.append(edit)
    parents={op for op in ops if journal[op]['identity']['kind']=='alert'}
    associated={op for op,row in journal.items()
                if row['identity'].get('parent') in parents}
    if not associated.issubset(ops):
        raise LedgerError('unexpected dependent operation')
    result=copy.deepcopy(state)
    result[KEY]['items'].pop(0)
    result['deliveries'].pop(key)
    result['zones'][key]=record['direction']
    return entry['id'],sorted(ops),result

class OptionalSettlementLedger(AlertDispatchLedger):
    def __init__(self,connect,scope,key,supervisor_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,supervisor_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3a FIFO settlement',hashlib.sha256).digest()
        self.checkpoint=PostgresCheckpoint(self,synthetic_only=True)
        self.binding_key=hmac.new(self.key,b'operation binding',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F.7c.1b.3a genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['F.7c.1b.3a settlement',self.scope,rev,previous])

    def _apply_event(self,state,event,previous):
        if event.get('kind')!='complete':
            if event.get('kind') in ('expose','ack') and any(
                    event.get('op') in item['operations']
                    for item in state.get('completed',{}).values()):
                raise LedgerError('settled operation is immutable')
            return super()._apply_event(state,event,previous)
        if (set(event)!={'kind','at','epoch','token','entry_id','operations','snapshot_digest'}
                or not integer(event['at'],state['clock'],2**63-1-MAX_TTL_MS)
                or not integer(event['epoch'],1,MAX_EVENTS)
                or state['owner'] is None or event['epoch']!=state['epoch']
                or not hex64(event['token']) or not hmac.compare_digest(event['token'],state['owner'])
                or event['at']>=state['expiry'] or not hex64(event['snapshot_digest'])
                or not integer(event['entry_id'],1,MAX_ID-1)):
            raise LedgerError('valid active owner and completion evidence required')
        ops=event['operations']
        if (not isinstance(ops,list) or not 2<=len(ops)<=4 or not all(hex64(op) for op in ops)
                or ops!=sorted(set(ops)) or any(state['operations'].get(op,{}).get('status') not in ('ack','intent','exposed') for op in ops)):
            raise LedgerError('two to four unique retained operations required')
        completed=state.setdefault('completed',{})
        prior_ops={op for item in completed.values() for op in item['operations']}
        if str(event['entry_id']) in completed or prior_ops.intersection(ops):
            raise LedgerError('duplicate settlement')
        if completed and event['entry_id']<=max(map(int,completed)):
            raise LedgerError('nonmonotonic settlement')
        completed[str(event['entry_id'])]=dict(operations=ops,revision=previous.revision,
                                               ledger_digest=previous.digest,snapshot_digest=event['snapshot_digest'])
        state['clock']=event['at']
        return state

    def _verify_snapshot(self,cur,expected,state,journal):
        actual,blob=self.checkpoint._latest(cur)
        if actual is None or actual.ledger!=expected:
            raise LedgerError('missing corresponding snapshot')
        # Authenticate historical record and receipt association from immutable
        # prior snapshots. Never manufacture a settlement marker on recovery.
        retired=set()
        for entry_id,item in state.get('completed',{}).items():
            pin=SnapshotPin(Pin(item['revision'],item['ledger_digest']),item['snapshot_digest'])
            if pin.ledger.revision>=expected.revision:
                raise LedgerError('invalid historical settlement revision')
            old=self._read_pair(cur,pin)
            subset={op:journal[op] for op in item['operations']}
            if retired.intersection(subset):
                raise LedgerError('overlapping historical settlements')
            cps={n:old[n][1] for n in NAMES[::2]}
            _verify(self.scope,cps,subset)
            eid,ops,_=_complete_plan(self.scope,cps[NAMES[0]],cps[NAMES[2]],journal)
            if str(eid)!=entry_id or ops!=item['operations']:
                raise LedgerError('historical settlement proof mismatch')
            retired.update(ops)
        # Across historical and active rows, message ID uniqueness is scoped
        # to chat. Edits must reference a parent, not occupy another target.
        targets=set()
        for row in journal.values():
            if row['status']=='acknowledged' and row['identity']['kind']!='edit':
                for mid in row['receipts']:
                    target=(str(row['payload']['chat_id']),mid)
                    if target in targets: raise LedgerError('duplicate historical receipt target')
                    targets.add(target)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            restore(root,blob,self.checkpoint.key,self.checkpoint._binding(expected),expected.revision)
            self.checkpoint._anchors(root)
            cps=_checkpoints(root)
            _verify(self.scope,cps,{op:row for op,row in journal.items() if op not in retired})
            pending={str(e['id']) for e in cps[NAMES[0]].get(KEY,{}).get('items',[])}
            if pending.intersection(state.get('completed',{})):
                raise LedgerError('settled FIFO entry reappeared')

    def append_checkpoint(self,root,expected,command,*,_fault=None,_prepare=None):
        if not isinstance(expected,SnapshotPin) or not isinstance(command,dict):
            raise LedgerError('exact command and pin required')
        cmd=json.loads(canonical(command))
        if cmd.get('kind')!='complete':
            return super().append_checkpoint(root,expected,cmd,_fault=_fault,_prepare=_prepare)
        if cmd.get('snapshot_digest')!=expected.digest:
            raise LedgerError('exact pre-completion snapshot required')
        def validate(cur,old,new):
            before=self._read_pair(cur,expected); after=self._read_pair(cur,new)
            if old!=expected.ledger or canonical(before[NAMES[2]])!=canonical(after[NAMES[2]]):
                raise LedgerError('manual or prior state changed')
            bg,b=before[NAMES[0]]; ag,a=after[NAMES[0]]
            # Authenticated new ledger still contains all operation receipts.
            from postgres_ledger import PostgresLedger
            state,_=PostgresLedger._replay(self,cur,new.ledger)
            journal=self._journal(cur,state)
            eid,ops,result=_complete_plan(self.scope,b,before[NAMES[2]][1],journal)
            if (eid!=cmd['entry_id'] or ops!=cmd['operations']
                    or ag!=bg+1 or canonical(result)!=canonical(a)):
                raise LedgerError('only exact terminal FIFO head may be consumed')
        return StrictReceiptLedger.append_checkpoint(self,root,expected,cmd,_fault=_fault,_prepare=_prepare,_validate=validate)

def complete_optional_head(checkpoint,*,reviewed=False,synthetic_only=False):
    """Exact no-network completion, no automatic repair after ambiguous commit."""
    cp=checkpoint
    if (reviewed is not True or synthetic_only is not True
            or not isinstance(cp,AdmissionCheckpoint) or not isinstance(cp.ledger,OptionalSettlementLedger)):
        raise LedgerError('explicit synthetic completion required')
    with cp._lock:
        try:
            raw=cp._guard()[1]
            from state_store import latest
            manual=latest(cp.root/NAMES[2])[1]
            with cp.ledger._tx() as cur:
                state,_=cp.ledger._replay(cur,cp.pin.ledger)
                journal=cp.ledger._journal(cur,state)
            eid,ops,result=_complete_plan(cp.ledger.scope,raw,manual,journal)
            cp.local.save(result)
            cp.pin=cp.coordinator.append(cp.root,dict(kind='complete',epoch=cp.epoch,token=cp.token,
                                                      entry_id=eid,operations=ops,snapshot_digest=cp.pin.digest))
            cp._guard()
            return eid
        except Exception:
            cp._fail()
            raise
