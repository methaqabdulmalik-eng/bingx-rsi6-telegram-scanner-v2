"""F.7c.2.4 single-prefix reclamation, disposable PostgreSQL fixture ONLY.

Admin moves an already independently saved exact prefix out of the hot
event table, atomically retaining a signed encrypted checkpoint. Normal
adapter cannot delete events or alter the marker. Absolute revision and
historical byte bounds deliberately remain. Not a production migration.
"""
from parallel_manual_ledger import ParallelManualLedger
from cold_archive import _guard,_inventory
from cold_archive_store import ColdArchiveStore
from replay_checkpoint import _open,_copy_order,replay_suffix
from delta_ledger import LedgerError,Pin,sha

def _fixture(ledger,pin,store,reviewed,synthetic_only):
    _guard(ledger,pin)
    if (reviewed is not True or synthetic_only is not True
            or not ledger.scope.startswith('fixture/')
            or type(store) is not ColdArchiveStore or pin.revision==0):
        raise LedgerError('explicit disposable fixture and archive required')

def _marker(cur,scope):
    cur.execute('SELECT revision,digest,blob,signature FROM f63_candidate.reclaimed_prefix WHERE scope=%s',(scope,))
    r=cur.fetchone()
    if r is None: raise LedgerError('reclamation marker missing')
    return Pin(r[0],r[1]),bytes(r[2]),r[3]

def _hot(cur,scope):
    cur.execute('SELECT count(*),coalesce(sum(octet_length(blob)),0) FROM f63_candidate.event WHERE scope=%s',(scope,))
    return cur.fetchone()

def reclaim_prefix(ledger,pin,store,blob,signature,admin_connect,*,reviewed=False,
                   synthetic_only=False,_fault=None):
    _fixture(ledger,pin,store,reviewed,synthetic_only)
    if not callable(admin_connect): raise LedgerError('separate fixture admin required')
    restored,size=_open(ledger,pin,blob,signature)
    archived=store.load(ledger,pin,reviewed=True)
    with ledger._tx(admin_connect) as cur:
        full,total=ledger._replay(cur,pin)
        current=_inventory(ledger,pin,full,total)
        if (archived!=current or _inventory(ledger,pin,restored,size)!=current
                or _copy_order(restored)!=_copy_order(full)):
            raise LedgerError('exact archived prefix and checkpoint mismatch')
        if (current['unresolved'] or current['pending_alerts']
                or any(r['status'] not in ('acknowledged','failed')
                       for r in full['manual_state']['manual']['records'].values())):
            raise LedgerError('unresolved or pending work forbids reclamation')
        if store.load(ledger,pin,reviewed=True)!=current:
            raise LedgerError('independent archive readback changed')
        rows,bytes_before=_hot(cur,ledger.scope)
        if (rows,bytes_before)!=(pin.revision,total):
            raise LedgerError('exact complete prefix required')
        cur.execute('INSERT INTO f63_candidate.reclaimed_prefix(scope,revision,digest,blob,signature) VALUES(%s,%s,%s,%s,%s)',
                    (ledger.scope,pin.revision,pin.digest,blob,signature))
        cur.execute('DELETE FROM f63_candidate.event WHERE scope=%s AND revision<=%s',
                    (ledger.scope,pin.revision))
        if cur.rowcount!=rows or _hot(cur,ledger.scope)!=(0,0):
            raise LedgerError('fixture prefix removal mismatch')
        recovered,recovered_total=replay_suffix(ledger,cur,pin,pin,blob,signature)
        if (_inventory(ledger,pin,recovered,recovered_total)!=current
                or _copy_order(recovered)!=_copy_order(full)):
            raise LedgerError('post-reclamation readback mismatch')
        if _fault is not None: _fault('before_commit')
    if _fault is not None: _fault('after_commit')
    return dict(removed_hot_events=rows,removed_hot_ciphertext_bytes=bytes_before,
                retained_checkpoint_bytes=len(blob),absolute_revision=pin.revision,
                cumulative_event_bytes=total,absolute_limits_reset=False,
                authorized_to_send=False)

class ReclaimedFixtureLedger(ParallelManualLedger):
    def __init__(self,connect,scope,key,public_key,reviewer_key,*,base,expected,store,
                 reviewed=False,synthetic_only=False):
        if not isinstance(expected,Pin) or not isinstance(base,Pin) or base.revision>expected.revision:
            raise LedgerError('exact external base and current pins required')
        super().__init__(connect,scope,key,public_key,reviewer_key,synthetic_only=synthetic_only)
        self._reader=ParallelManualLedger(connect,scope,key,public_key,reviewer_key,synthetic_only=synthetic_only)
        _fixture(self._reader,base,store,reviewed,synthetic_only)
        self._base=base
        self._store=store
        archived=store.load(self._reader,base,reviewed=True)
        with self._tx() as cur:
            marker,b,s=_marker(cur,scope)
            if marker!=base: raise LedgerError('unexpected reclamation marker')
            state,total=_open(self._reader,base,b,s)
            if _inventory(self._reader,base,state,total)!=archived:
                raise LedgerError('archive and retained checkpoint mismatch')
            self._blob=b
            self._signature=s
            self._replay(cur,expected)

    def bootstrap(self,admin_connect):
        raise LedgerError('reclaimed fixture cannot initialize scope')

    def _replay(self,cur,expected):
        state,total=replay_suffix(self._reader,cur,self._base,expected,self._blob,self._signature)
        marker,b,s=_marker(cur,self.scope)
        if marker!=self._base or b!=self._blob or s!=self._signature:
            raise LedgerError('reclamation marker changed')
        cur.execute('SELECT 1 FROM f63_candidate.event WHERE scope=%s AND revision<=%s LIMIT 1',
                    (self.scope,self._base.revision))
        if cur.fetchone() is not None: raise LedgerError('unexpected hot prefix row')
        return state,total

    def audit_archive(self,expected,*,reviewed=False):
        if reviewed is not True: raise LedgerError('explicit archive audit required')
        archived=self._store.load(self._reader,self._base,reviewed=True)
        base_state,base_total=_open(self._reader,self._base,self._blob,self._signature)
        if archived!=_inventory(self._reader,self._base,base_state,base_total):
            raise LedgerError('archive readback mismatch')
        with self._tx() as cur:
            state,total=self._replay(cur,expected)
            rows,hot_bytes=_hot(cur,self.scope)
            if rows!=expected.revision-self._base.revision or total!=base_total+hot_bytes:
                raise LedgerError('hot and archived totals mismatch')
            return dict(inventory=_inventory(self._reader,expected,state,total),
                        hot_events=rows,hot_ciphertext_bytes=hot_bytes,
                        archived_events=self._base.revision,archived_ciphertext_bytes=base_total,
                        checkpoint_bytes=len(self._blob),absolute_limits_reset=False)
