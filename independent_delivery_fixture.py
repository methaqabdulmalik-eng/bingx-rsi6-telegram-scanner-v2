"""F.7c.1b.3a independent timeout handling and optional timing edits.
Fresh synthetic scope, actual sender callbacks, no live transport.
No retry, no fabricated ACK, and no retirement of unresolved effects.
"""
import copy
import hashlib
import hmac
from delta_ledger import LedgerError,canonical
from postgres_checkpoint import PostgresCheckpoint
from settlement_ledger import SettlementLedger
from alert_dispatch_fixture import SyntheticAlertDispatch,_head,_alert_identity
from operation_identity import operation_id
from signal_outbox import KEY

class IndependentDeliveryLedger(SettlementLedger):
    def __init__(self,connect,scope,key,supervisor_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,supervisor_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3a independent effects',hashlib.sha256).digest()
        self.checkpoint=PostgresCheckpoint(self,synthetic_only=True)
        self.binding_key=hmac.new(self.key,b'operation binding',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F.7c.1b.3a genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['F.7c.1b.3a independent effects',self.scope,rev,previous])

    def _completion_operations_valid(self,state,ops):
        # Exact parent/edit membership and receipts checked under snapshot
        # validation, not inferred merely from the number of ACKs.
        statuses=[state['operations'].get(op,{}).get('status') for op in ops]
        return 2<=len(ops)<=4 and statuses.count('ack')>=2 and all(s in ('ack','exposed') for s in statuses)

    def _plan(self,state,manual,journal):
        entry,key,record,dests=self._dispatch_head(state,manual)
        if key not in state.get('deliveries',{}): raise LedgerError('persisted delivery required')
        ops=[]
        for dest in dests:
            ack=record['destinations'][dest]
            if ack.get('status')!='acknowledged': raise LedgerError('both initial receipts required')
            parent=operation_id(self.scope,_alert_identity(key,record,dest))
            row=journal.get(parent,{})
            if row.get('status') not in ('ack','acknowledged') or row.get('receipts')!=[ack['message_id']]:
                raise LedgerError('exact initial receipt required')
            ops.append(parent)
            edit=operation_id(self.scope,dict(kind='edit',parent=parent,destination=dest))
            if edit in journal:
                row=journal[edit]
                status=row.get('status')
                if status in ('ack','acknowledged'):
                    if row.get('receipts')!=[ack['message_id']]: raise LedgerError('edit target mismatch')
                elif status!='exposed' or 'receipts' in row:
                    raise LedgerError('unexposed or inconsistent edit requires review')
                ops.append(edit)
            # An omitted edit has no journal evidence of an effect. An exposed
            # edit is retained in historical proof and still blocks retirement.
        result=copy.deepcopy(state)
        result[KEY]['items'].pop(0)
        result['deliveries'].pop(key)
        result['zones'][key]=record['direction']
        return entry['id'],sorted(ops),result

class IndependentSyntheticDispatch(SyntheticAlertDispatch):
    def __init__(self,checkpoint,scanner,transport,*,policy=None,synthetic_only=False):
        if not isinstance(checkpoint.ledger,IndependentDeliveryLedger):
            raise LedgerError('independent delivery fixture required')
        super().__init__(checkpoint,scanner,transport,policy=policy,synthetic_only=synthetic_only)

    def _independent_timeout(self):
        return True
