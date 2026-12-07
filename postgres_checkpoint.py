"""F.6.4a quiescent checkpoint evidence in isolated PostgreSQL.
No production entrypoint, automatic resume, or live transport authorization.
Caller must independently retain BOTH exact ledger and snapshot pins.
"""
from dataclasses import dataclass
import hmac
import hashlib
from pathlib import Path
import tempfile
from delta_ledger import Pin, LedgerError, hex64, sha
from postgres_ledger import PostgresLedger
from session_state import seal, restore, NAMES, MAX_BYTES
from state_store import latest, digest, session_lock

@dataclass(frozen=True)
class SnapshotPin:
    ledger: Pin
    digest: str
    def __post_init__(self):
        if not isinstance(self.ledger,Pin) or not hex64(self.digest):
            raise LedgerError('invalid snapshot pin')

class PostgresCheckpoint:
    def __init__(self,ledger,*,synthetic_only=False):
        if synthetic_only is not True or not isinstance(ledger,PostgresLedger):
            raise LedgerError('explicit synthetic ledger required')
        self.ledger=ledger
        self.key=hmac.new(ledger.key,b'F.6.4a checkpoint',hashlib.sha256).digest()

    def _binding(self,pin):
        return self.ledger.scope+'/F.6.4a/'+pin.digest

    def _anchors(self,root):
        anchors={}
        for name in NAMES[::2]:
            g,s,repair=latest(root/name)
            if g<=0 or repair or not (root/(name+'.bak')).is_file():
                raise LedgerError('incomplete checkpoint pair')
            anchors[name]=(g,digest(g,s))
        return anchors

    def _clean(self,cur,pin):
        state,_=self.ledger._replay(cur,pin)
        if state['owner'] is not None or any(r['status']!='ack' for r in state['operations'].values()):
            raise LedgerError('unresolved owner or operations; evidence only')
        return state

    def _latest(self,cur):
        cur.execute('SELECT revision,ledger_digest,snapshot_digest,blob FROM f63_candidate.snapshot WHERE scope=%s ORDER BY revision DESC LIMIT 1',
                    (self.ledger.scope,))
        row=cur.fetchone()
        if row is None: return None,None
        revision,ld,sd,data=row
        pin=SnapshotPin(Pin(revision,ld),sd)
        return pin,self._materialize(cur,pin,data)

    def _materialize(self,cur,pin,data):
        """Legacy full ciphertext; isolated subclasses may reconstruct it."""
        blob=bytes(data) if isinstance(data,(bytes,memoryview)) else None
        if blob is None or not 32<=len(blob)<=MAX_BYTES+32 or sha(blob)!=pin.digest:
            raise LedgerError('snapshot ciphertext mismatch')
        return blob

    def _decode_anchors(self,pin,blob):
        try:
            with tempfile.TemporaryDirectory() as d:
                root=Path(d)
                restore(root,blob,self.key,self._binding(pin.ledger),pin.ledger.revision)
                return self._anchors(root)
        except Exception as exc: raise LedgerError('snapshot authentication failed') from exc

    def publish(self,root,expected,previous,*,reviewed=False,_fault=None):
        if reviewed is not True or not isinstance(expected,Pin) or (previous is not None and not isinstance(previous,SnapshotPin)):
            raise LedgerError('review and exact pins required')
        root=Path(root)
        with session_lock(root/'.scanner-session.lock'):
            with self.ledger._tx() as cur:
                self._clean(cur,expected)
                actual,old_blob=self._latest(cur)
                if actual!=previous: raise LedgerError('previous snapshot pin mismatch')
                anchors=self._anchors(root)
                if actual is not None:
                    if expected.revision<=actual.ledger.revision: raise LedgerError('snapshot revision must advance')
                    if actual.ledger.revision:
                        cur.execute('SELECT digest FROM f63_candidate.event WHERE scope=%s AND revision=%s',
                                    (self.ledger.scope,actual.ledger.revision))
                        ancestor=cur.fetchone()
                        if ancestor!=(actual.ledger.digest,):
                            raise LedgerError('previous snapshot is not on current ledger chain')
                    prior=self._decode_anchors(actual,old_blob)
                    for name,(g,d) in anchors.items():
                        pg,pd=prior[name]
                        if g<pg or (g==pg and d!=pd): raise LedgerError('checkpoint rollback or divergence')
                blob=seal(root,self.key,self._binding(expected),expected.revision)
                pin=SnapshotPin(expected,sha(blob))
                if self._decode_anchors(pin,blob)!=anchors: raise LedgerError('snapshot verification mismatch')
                cur.execute('INSERT INTO f63_candidate.snapshot(scope,revision,ledger_digest,snapshot_digest,blob) VALUES(%s,%s,%s,%s,%s)',
                            (self.ledger.scope,expected.revision,expected.digest,pin.digest,blob))
                if cur.rowcount!=1: raise LedgerError('snapshot insert failed')
                if _fault is not None: _fault('before_commit',pin)
            if _fault is not None: _fault('after_commit',pin)
        return pin

    def recover(self,root,expected,*,reviewed=False):
        """Restore exact quiescent evidence only. No session marker or claim."""
        if reviewed is not True or not isinstance(expected,SnapshotPin):
            raise LedgerError('review and exact snapshot pin required')
        root=Path(root)
        if root.is_symlink() or not root.is_dir(): raise LedgerError('fresh trusted directory required')
        with session_lock(root/'.scanner-session.lock'):
            if any(p.name!='.scanner-session.lock' for p in root.iterdir()):
                raise LedgerError('recovery target not empty')
            with self.ledger._tx() as cur:
                state=self._clean(cur,expected.ledger)
                actual,blob=self._latest(cur)
                if actual!=expected: raise LedgerError('snapshot pin mismatch')
                anchors=self._decode_anchors(actual,blob)
                restore(root,blob,self.key,self._binding(actual.ledger),actual.ledger.revision)
                if self._anchors(root)!=anchors: raise LedgerError('restored anchors mismatch')
                return {'anchors':anchors,'operations':state['operations'],'authorized_to_send':False}
