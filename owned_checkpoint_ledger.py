"""F.6.4b synthetic atomic owned-state evidence.
Fresh fixture only; no migration, transport, automatic takeover or resume.
Full snapshots are deliberately bounded, not an efficient production design.
"""
import hmac
import hashlib
from pathlib import Path
from delta_ledger import GENESIS, ZERO, LedgerError, canonical, sha
from postgres_ledger import PostgresLedger
from postgres_checkpoint import PostgresCheckpoint, SnapshotPin
from session_state import seal, restore
from state_store import session_lock

MAX_SNAPSHOT_TOTAL = 64*1024*1024

class OwnedCheckpointLedger(PostgresLedger):
    def __init__(self,connect,scope,key,*,synthetic_only=False):
        super().__init__(connect,scope,key,synthetic_only=synthetic_only)
        # A legacy reader cannot claim this scope even at genesis.
        self.key=hmac.new(self.key,b'F.6.4b owned snapshot ledger',hashlib.sha256).digest()
        self.checkpoint=PostgresCheckpoint(self,synthetic_only=True)

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F.6.4b genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['F.6.4b owned checkpoint',self.scope,rev,previous])

    def bootstrap(self,*args,**kwargs):
        raise LedgerError('use atomic bootstrap_checkpoint')

    def append(self,*args,**kwargs):
        raise LedgerError('use atomic append_checkpoint')

    def _root(self,root):
        root=Path(root)
        if root.is_symlink() or not root.is_dir():
            raise LedgerError('trusted existing directory required')
        return root

    def _store_snapshot(self,cur,root,ledger_pin,previous):
        c=self.checkpoint
        actual,old_blob=c._latest(cur)
        if actual!=previous: raise LedgerError('exact previous snapshot pin required')
        anchors=c._anchors(root)
        if previous is not None:
            prior=c._decode_anchors(previous,old_blob)
            for name,(g,d) in anchors.items():
                pg,pd=prior[name]
                if g<pg or (g==pg and d!=pd):
                    raise LedgerError('checkpoint rollback or divergence')
        blob=seal(root,c.key,c._binding(ledger_pin),ledger_pin.revision)
        pin=SnapshotPin(ledger_pin,sha(blob))
        if c._decode_anchors(pin,blob)!=anchors:
            raise LedgerError('snapshot verification mismatch')
        cur.execute('SELECT COALESCE(sum(octet_length(blob)),0) FROM f63_candidate.snapshot WHERE scope=%s',(self.scope,))
        if cur.fetchone()[0]+len(blob)>MAX_SNAPSHOT_TOTAL:
            raise LedgerError('snapshot capacity exhausted; no eviction')
        cur.execute('INSERT INTO f63_candidate.snapshot(scope,revision,ledger_digest,snapshot_digest,blob) VALUES(%s,%s,%s,%s,%s)',
                    (self.scope,ledger_pin.revision,ledger_pin.digest,pin.digest,blob))
        if cur.rowcount!=1: raise LedgerError('snapshot insert failed')
        return pin

    def bootstrap_checkpoint(self,root,admin_connect,*,reviewed=False):
        if reviewed is not True or not callable(admin_connect):
            raise LedgerError('explicit bootstrap review and admin required')
        root=self._root(root)
        with session_lock(root/'.scanner-session.lock'):
            with self._tx(admin_connect) as cur:
                cur.execute('INSERT INTO f63_candidate.head(scope,revision,digest,genesis_tag) VALUES(%s,0,%s,%s)',
                            (self.scope,ZERO,self._genesis_tag()))
                pin=self._store_snapshot(cur,root,GENESIS,None)
        return pin

    def _prepare_checkpoint(self,cur,old,new,prepare):
        if prepare is not None: prepare(old,new)

    def append_checkpoint(self,root,expected,command,*,_fault=None,_prepare=None,_validate=None):
        if not isinstance(expected,SnapshotPin):
            raise LedgerError('exact independent snapshot and ledger pin required')
        root=self._root(root)
        result=[]
        def extra(cur,old,new):
            if old!=expected.ledger or new.revision!=old.revision+1:
                raise LedgerError('ledger/snapshot revision mismatch')
            result.append(self._store_snapshot(cur,root,new,expected))
            if _validate is not None: _validate(cur,old,result[0])
            # Optional trusted independent witness, before final lease check.
            self._prepare_checkpoint(cur,expected,result[0],_prepare)
        def fault(stage,pin):
            if len(result)!=1 or result[0].ledger!=pin:
                raise LedgerError('missing atomic snapshot')
            if _fault is not None: _fault(stage,result[0])
        with session_lock(root/'.scanner-session.lock'):
            new=self._append_atomic(expected.ledger,command,_extra=extra,_fault=fault)
        if len(result)!=1 or result[0].ledger!=new:
            raise LedgerError('atomic result mismatch')
        return result[0]

    def recover_evidence(self,root,expected,*,reviewed=False):
        """Read-only review of active/expired state. Never issue send permission."""
        if reviewed is not True or not isinstance(expected,SnapshotPin):
            raise LedgerError('explicit review and exact independent pin required')
        root=self._root(root)
        c=self.checkpoint
        with session_lock(root/'.scanner-session.lock'):
            if any(p.name!='.scanner-session.lock' for p in root.iterdir()):
                raise LedgerError('recovery target not empty')
            with self._tx() as cur:
                state,_=self._replay(cur,expected.ledger)
                actual,blob=c._latest(cur)
                if actual!=expected: raise LedgerError('snapshot pin mismatch')
                now=self._now(cur)
                if now<state['clock']: raise LedgerError('provider clock regressed')
                anchors=c._decode_anchors(actual,blob)
                restore(root,blob,c.key,c._binding(actual.ledger),actual.ledger.revision)
                if c._anchors(root)!=anchors: raise LedgerError('restored anchors mismatch')
                ops=state['operations']
                return dict(anchors=anchors,operations=ops,epoch=state['epoch'],
                            owner_present=state['owner'] is not None,
                            lease_expired=state['owner'] is not None and now>=state['expiry'],
                            unexposed=sorted(k for k,v in ops.items() if v['status']=='intent'),
                            uncertain=sorted(k for k,v in ops.items() if v['status']=='exposed'),
                            acknowledged=sorted(k for k,v in ops.items() if v['status']=='ack'),
                            authorized_to_send=False)
