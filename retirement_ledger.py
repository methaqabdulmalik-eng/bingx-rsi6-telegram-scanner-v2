"""F.7b isolated, reviewed retirement and fresh registered owner.
No production transport, no automatic takeover, no live cloud attestation.
Trusted supervisor and independent witness are synthetic fixture assumptions.
"""
import hashlib
import hmac
import json
from pathlib import Path
import tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from delta_ledger import LedgerError, canonical, sha, hex64, integer, MAX_EVENTS, MAX_TTL_MS, transition
from postgres_checkpoint import PostgresCheckpoint,SnapshotPin
from strict_receipt_ledger import StrictReceiptLedger,_checkpoints
from termination_review import FixtureSupervisor,TerminationReceipt,_pin
from independent_pin_witness import WitnessedRecovery
from session_state import restore

def signed_registration(supervisor,pin,token,ttl):
    """Only trusted synthetic supervisor, binding actual registered child."""
    if (not isinstance(supervisor,FixtureSupervisor) or supervisor.process.poll() is not None
            or not hex64(token) or not integer(ttl,1000,MAX_TTL_MS)):
        raise LedgerError('live registered fixture required')
    body=canonical(dict(version=1,scope=supervisor.scope,epoch=supervisor.epoch,
                        runner_id=supervisor.runner_id,pin=_pin(pin),
                        token_hash=sha(token.encode('ascii')),ttl=ttl))
    return dict(body=body.hex(),signature=supervisor.key.sign(body).hex())

def encode_termination(receipt):
    if not isinstance(receipt,TerminationReceipt): raise LedgerError('termination receipt required')
    return dict(body=receipt.body.hex(),signature=receipt.signature.hex())

class RetirementLedger(StrictReceiptLedger):
    def __init__(self,connect,scope,key,supervisor_key,*,synthetic_only=False):
        if not isinstance(supervisor_key,Ed25519PublicKey): raise LedgerError('trusted supervisor key required')
        super().__init__(connect,scope,key,synthetic_only=synthetic_only)
        self.supervisor_key=supervisor_key
        self.key=hmac.new(self.key,b'F.7b registered retirement\0'+supervisor_key.public_bytes(Encoding.Raw,PublicFormat.Raw),hashlib.sha256).digest()
        self.checkpoint=PostgresCheckpoint(self,synthetic_only=True)
        self.binding_key=hmac.new(self.key,b'operation binding',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F.7b genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['F.7b retirement',self.scope,rev,previous])

    def _signed(self,proof,fields,epoch,previous):
        try:
            if not isinstance(proof,dict) or set(proof)!={'body','signature'}:
                raise LedgerError('invalid proof shape')
            if not isinstance(proof['body'],str) or len(proof['body'])>4096 or not isinstance(proof['signature'],str) or len(proof['signature'])!=128:
                raise LedgerError('invalid proof bounds')
            raw=bytes.fromhex(proof['body']); sig=bytes.fromhex(proof['signature'])
            if raw.hex()!=proof['body'] or sig.hex()!=proof['signature']:
                raise LedgerError('noncanonical proof encoding')
            self.supervisor_key.verify(sig,raw)
            b=json.loads(raw)
            if (canonical(b)!=raw or set(b)!=fields or type(b['version']) is not int or b['version']!=1
                    or b['scope']!=self.scope or type(b['epoch']) is not int or b['epoch']!=epoch
                    or not hex64(b['runner_id']) or not isinstance(b['pin'],list) or len(b['pin'])!=3
                    or type(b['pin'][0]) is not int or b['pin'][:2]!=[previous.revision,previous.digest]
                    or not hex64(b['pin'][2])):
                raise LedgerError('proof binding mismatch')
            return b
        except Exception as exc: raise LedgerError('signed supervisor proof rejected') from exc

    def _apply_event(self,state,event,previous):
        kind=event.get('kind')
        if kind=='claim':
            if set(event)!={'kind','at','epoch','token','ttl','registration'} or not hex64(event['token']):
                raise LedgerError('signed registration required')
            b=self._signed(event['registration'],{'version','scope','epoch','runner_id','pin','token_hash','ttl'},event['epoch'],previous)
            token_hash=sha(event['token'].encode('ascii'))
            if (b['token_hash']!=token_hash or type(b['ttl']) is not int or b['ttl']!=event['ttl']
                    or b['runner_id'] in state.get('runner_history',[])
                    or token_hash in state.get('token_history',[])):
                raise LedgerError('registration or reused identity mismatch')
            transition(state,{k:v for k,v in event.items() if k!='registration'})
            state['runner_id']=b['runner_id']
            state.setdefault('runner_history',[]).append(b['runner_id'])
            state.setdefault('token_history',[]).append(token_hash)
        elif kind=='retire':
            if (set(event)!={'kind','at','epoch','reviewed','termination'}
                    or event['reviewed'] is not True or not integer(event['epoch'],1,MAX_EVENTS)
                    or not integer(event['at'],state['clock'],2**63-1-MAX_TTL_MS)
                    or state['owner'] is None or event['epoch']!=state['epoch']
                    or event['at']<state['expiry'] or any(r['status']!='ack' for r in state['operations'].values())):
                raise LedgerError('expired owner and complete receipts required')
            b=self._signed(event['termination'],{'version','scope','epoch','runner_id','pin','exit_status'},event['epoch'],previous)
            if b['runner_id']!=state.get('runner_id') or type(b['exit_status']) is not int:
                raise LedgerError('termination does not match registered owner')
            state.update(owner=None,expiry=0,runner_id=None,clock=event['at'])
        else:
            transition(state,event)
            if kind=='release': state['runner_id']=None
        return state

    def _unchanged_clean_checkpoint(self,cur,old,new,expected):
        c=self.checkpoint
        cur.execute('SELECT ledger_digest,snapshot_digest,blob FROM f63_candidate.snapshot WHERE scope=%s AND revision=%s',
                    (self.scope,old.revision))
        row=cur.fetchone()
        if row is None or row[:2]!=(old.digest,expected.digest):
            raise LedgerError('old snapshot mismatch')
        old_blob=bytes(row[2])
        if sha(old_blob)!=expected.digest: raise LedgerError('old snapshot integrity')
        actual,blob=c._latest(cur)
        if actual!=new: raise LedgerError('new snapshot mismatch')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            restore(root,old_blob,c.key,c._binding(old),old.revision)
            anchors=c._anchors(root)
            state=_checkpoints(root)
            if c._decode_anchors(new,blob)!=anchors:
                raise LedgerError('ownership change must preserve exact checkpoint anchors')
            for r in state['alert_state.json'].get('deliveries',{}).values():
                if any(e.get('status') in ('in_flight','uncertain') for e in r['destinations'].values()):
                    raise LedgerError('unsettled alert checkpoint')
            for r in state['manual_state.json']['manual']['records'].values():
                if r.get('status') in ('in_flight','uncertain'):
                    raise LedgerError('unsettled manual checkpoint')
            if state['alert_state.json'].get('signal_quarantine'):
                raise LedgerError('quarantine requires separate review')

    def append_checkpoint(self,root,expected,command,*,_fault=None,_prepare=None):
        if not isinstance(expected,SnapshotPin) or not isinstance(command,dict):
            raise LedgerError('exact command and pin required')
        try: cmd=json.loads(canonical(command))
        except Exception as exc: raise LedgerError('invalid command') from exc
        kind=cmd.get('kind')
        if kind in ('claim','retire'):
            key='registration' if kind=='claim' else 'termination'
            fields={'version','scope','epoch','runner_id','pin'} | ({'token_hash','ttl'} if kind=='claim' else {'exit_status'})
            b=self._signed(cmd.get(key),fields,cmd.get('epoch'),expected.ledger)
            if b['pin']!=_pin(expected): raise LedgerError('exact snapshot proof required')
        def validate(cur,old,new):
            if kind in ('claim','retire','release'):
                self._unchanged_clean_checkpoint(cur,old,new,expected)
        return super().append_checkpoint(root,expected,cmd,_fault=_fault,_prepare=_prepare,_validate=validate)

class ReviewedRetirement:
    """Use fresh exact recovered evidence, not arbitrary local state."""
    def __init__(self,coordinator,*,synthetic_only=False):
        if (synthetic_only is not True or not isinstance(coordinator,WitnessedRecovery)
                or not isinstance(coordinator.ledger,RetirementLedger)):
            raise LedgerError('explicit synthetic retirement coordinator required')
        self.coordinator=coordinator

    def retire(self,receipt,*,reviewed=False,_fault=None):
        if reviewed is not True: raise LedgerError('explicit retirement review required')
        pin=self.coordinator.witness.current()
        proof=encode_termination(receipt)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            state=self.coordinator.recover(root,reviewed=True)
            if self.coordinator.witness.current()!=pin: raise LedgerError('witness changed')
            return self.coordinator.append(root,dict(kind='retire',epoch=state['epoch'],reviewed=True,termination=proof),_fault=_fault)
