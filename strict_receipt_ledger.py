"""F.6.4c.2 strict synthetic correspondence, never a live transport.
Fresh scope only. Retain all journaled original records; no retirement yet.
"""
import copy
import hmac
import hashlib
import json
import secrets
from pathlib import Path
import tempfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from delta_ledger import LedgerError,canonical,sha,hex64
from owned_checkpoint_ledger import OwnedCheckpointLedger
from postgres_checkpoint import PostgresCheckpoint,SnapshotPin
from session_state import NAMES,restore
from state_store import latest
from fenced_vault import _payload,_receipts
from operation_identity import resolve,operation_id,reject_overlap,reconcile_acknowledged

MAX_BINDING=65536

def _checkpoints(root):
    return {n:latest(root/n)[1] for n in NAMES[::2]}

def _binding(scope,stream,method,payload,identity):
    if stream not in ('alert','manual') or not isinstance(identity,dict):
        raise LedgerError('invalid operation binding')
    try:
        b=dict(stream=stream,method=method,payload=_payload(method,payload),identity=identity)
        raw=canonical(b)
        if len(raw)>MAX_BINDING: raise LedgerError('binding too large')
        return operation_id(scope,identity),json.loads(raw)
    except Exception as exc: raise LedgerError('invalid operation binding') from exc

def _verify(scope,checkpoints,journal):
    """Verify existing state, not reconcile it by inventing acknowledgements."""
    try:
        acknowledged={}
        alerts=set(); manual=set(); targets=set()
        for op,row in journal.items():
            ident=row['identity']; kind=ident['kind']; payload=row['payload']
            if operation_id(scope,ident)!=op: raise LedgerError('logical identity mismatch')
            if row['status']=='acknowledged':
                acknowledged[op]=row
                if kind!='edit':
                    for mid in row['receipts']:
                        target=(str(payload['chat_id']),mid)
                        if target in targets: raise LedgerError('duplicate receipt target')
                        targets.add(target)
                if kind=='alert': alerts.add((ident['key'],ident['destination']))
                if kind=='manual': manual.update(str(i) for i in ident['ids'])
            else:
                if resolve(row['stream'],row['method'],payload,checkpoints,journal)!=ident:
                    raise LedgerError('unsettled operation no longer matches checkpoint')
        # Existing strict reconciliation may apply a known receipt. Here require
        # the checkpoint ALREADY contains exactly the resulting acknowledgement.
        expected=copy.deepcopy(checkpoints)
        for epoch in {r['epoch'] for r in acknowledged.values()}:
            reconcile_acknowledged(scope,acknowledged,epoch,expected)
        if canonical(expected)!=canonical(checkpoints):
            raise LedgerError('receipt not reflected in checkpoint')
        for key,record in checkpoints['alert_state.json'].get('deliveries',{}).items():
            for dest,entry in record['destinations'].items():
                if entry['status']=='acknowledged' and (key,dest) not in alerts:
                    raise LedgerError('checkpoint ACK without ledger evidence')
        for source,entry in checkpoints['manual_state.json']['manual']['records'].items():
            if entry.get('status')=='acknowledged' and source not in manual:
                raise LedgerError('manual ACK without ledger evidence')
    except LedgerError: raise
    except Exception as exc: raise LedgerError('checkpoint receipt correspondence failed') from exc

class StrictReceiptLedger(OwnedCheckpointLedger):
    def __init__(self,connect,scope,key,*,synthetic_only=False):
        super().__init__(connect,scope,key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.6.4c.2 strict receipts',hashlib.sha256).digest()
        self.checkpoint=PostgresCheckpoint(self,synthetic_only=True)
        self.binding_key=hmac.new(self.key,b'operation binding',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F.6.4c.2 genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['F.6.4c.2 receipts',self.scope,rev,previous])

    def _binding_aad(self,op):
        return canonical(['F.6.4c.2 operation',self.scope,op])

    def _journal(self,cur,state):
        cur.execute('SELECT op,blob FROM f63_candidate.operation_binding WHERE scope=%s ORDER BY op',(self.scope,))
        journal={}
        for op,data in cur:
            if op not in state['operations'] or not hex64(op) or op in journal:
                raise LedgerError('unexpected operation binding')
            blob=bytes(data)
            if not 28<=len(blob)<=MAX_BINDING+28: raise LedgerError('invalid binding size')
            try:
                raw=AESGCM(self.binding_key).decrypt(blob[:12],blob[12:],self._binding_aad(op))
                b=json.loads(raw)
                if set(b)!={'stream','method','payload','identity'} or canonical(b)!=raw:
                    raise LedgerError('invalid binding format')
                derived,verified=_binding(self.scope,**b)
                row=state['operations'][op]
                if derived!=op or canonical(verified)!=raw or sha(raw)!=row['payload_sha']:
                    raise LedgerError('binding does not match authenticated intent')
                journal[op]={**b,**row,'status':'acknowledged' if row['status']=='ack' else row['status']}
            except Exception as exc: raise LedgerError('binding authentication failed') from exc
        if journal.keys()!=state['operations'].keys(): raise LedgerError('missing operation binding')
        return journal

    def _verify_snapshot(self,cur,expected,state,journal):
        actual,blob=self.checkpoint._latest(cur)
        if actual is None or actual.ledger!=expected: raise LedgerError('missing corresponding snapshot')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            restore(root,blob,self.checkpoint.key,self.checkpoint._binding(expected),expected.revision)
            self.checkpoint._anchors(root)
            _verify(self.scope,_checkpoints(root),journal)

    def _replay(self,cur,expected):
        state,total=super()._replay(cur,expected)
        self._verify_snapshot(cur,expected,state,self._journal(cur,state))
        return state,total

    def bootstrap_checkpoint(self,root,admin_connect,*,reviewed=False):
        # Validate the same snapshot that is written while holding the root lock,
        # via overridden _store_snapshot. Existing data is never migrated.
        return super().bootstrap_checkpoint(root,admin_connect,reviewed=reviewed)

    def _store_snapshot(self,cur,root,ledger_pin,previous):
        pin=super()._store_snapshot(cur,root,ledger_pin,previous)
        if previous is None:
            state,_=super()._replay(cur,ledger_pin)
            self._verify_snapshot(cur,ledger_pin,state,self._journal(cur,state))
        return pin

    def append_checkpoint(self,root,expected,command,*,_fault=None,_prepare=None,_validate=None):
        if not isinstance(command,dict) or not isinstance(expected,SnapshotPin):
            raise LedgerError('exact pinned command required')
        try: cmd=json.loads(canonical(command))
        except Exception as exc: raise LedgerError('invalid command') from exc
        kind=cmd.get('kind'); binding=None; response=None
        if kind=='intent':
            if set(cmd)!={'kind','epoch','token','stream','method','payload','identity'}:
                raise LedgerError('exact logical intent binding required')
            op,binding=_binding(self.scope,cmd.pop('stream'),cmd.pop('method'),cmd.pop('payload'),cmd.pop('identity'))
            cmd.update(op=op,payload_sha=sha(canonical(binding)))
        elif kind=='ack':
            if set(cmd)!={'kind','epoch','token','op','receipts','response'}:
                raise LedgerError('explicit transport result required')
            response=cmd.pop('response')
        def validate(cur,old,new):
            state,_=super(StrictReceiptLedger,self)._replay(cur,new.ledger)
            if binding is not None:
                # Existing bindings are authenticated before addition by _replay.
                prior={**state,'operations':{k:v for k,v in state['operations'].items() if k!=cmd['op']}}
                journal=self._journal(cur,prior)
                raw=canonical(binding)
                nonce=secrets.token_bytes(12)
                blob=nonce+AESGCM(self.binding_key).encrypt(nonce,raw,self._binding_aad(cmd['op']))
                reject_overlap(binding['identity'],journal)
                cur.execute('INSERT INTO f63_candidate.operation_binding(scope,op,blob) VALUES(%s,%s,%s)',
                            (self.scope,cmd['op'],blob))
            journal=self._journal(cur,state)
            if kind=='ack':
                row=journal[cmd['op']]
                try:
                    ids=_receipts(row['method'],row['payload'],response)
                    if ids!=cmd['receipts']: raise LedgerError('response receipt mismatch')
                    if row['method'] in ('sendMessage','editMessageText'):
                        if not isinstance(response,dict) or not isinstance(response.get('chat'),dict) or str(response['chat'].get('id'))!=str(row['payload']['chat_id']):
                            raise LedgerError('response chat mismatch')
                except Exception as exc: raise LedgerError('invalid receipt response') from exc
            self._verify_snapshot(cur,new.ledger,state,journal)
            if _validate is not None: _validate(cur,old,new)
        return super().append_checkpoint(root,expected,cmd,_fault=_fault,_prepare=_prepare,_validate=validate)
