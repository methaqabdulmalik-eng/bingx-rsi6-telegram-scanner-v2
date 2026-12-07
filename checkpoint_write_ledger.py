"""F.7c.2.3b.1 opt-in synthetic checkpoint-backed append candidate.

Preserves existing encrypted event format, full logical bounds and CAS.
Activation proves archive, signed checkpoint, and current full replay agree.
Subsequent transactions trust the reviewed checkpoint and authenticate suffix
only. No prefix deletion, transport binding, new owner or live authority.
"""
from parallel_manual_ledger import ParallelManualLedger
from cold_archive import _inventory
from cold_archive_store import ColdArchiveStore
from replay_checkpoint import _open,replay_suffix,_copy_order
from delta_ledger import LedgerError,Pin

class CheckpointWriteLedger(ParallelManualLedger):
    def __init__(self,connect,scope,key,public_key,reviewer_key,*,base,expected,
                 blob,signature,store,reviewed=False,synthetic_only=False):
        if (reviewed is not True or synthetic_only is not True
                or type(store) is not ColdArchiveStore
                or not isinstance(base,Pin) or not isinstance(expected,Pin)
                or base.revision>expected.revision):
            raise LedgerError('explicit exact checkpoint writer required')
        super().__init__(connect,scope,key,public_key,reviewer_key,synthetic_only=True)
        # Exact original reader: same scope, key and event format, not the
        # accelerated subclass. Its full replay remains independently usable.
        reader=ParallelManualLedger(connect,scope,key,public_key,reviewer_key,synthetic_only=True)
        archived=store.load(reader,base,reviewed=True)
        state,total=_open(reader,base,blob,signature)
        if _inventory(reader,base,state,total)!=archived:
            raise LedgerError('checkpoint and archived prefix differ')
        with reader._tx() as cur:
            full,full_total=reader._replay(cur,expected)
            fast,fast_total=replay_suffix(reader,cur,base,expected,blob,signature)
            if (_inventory(reader,expected,full,full_total)!=_inventory(reader,expected,fast,fast_total)
                    or _copy_order(full)!=_copy_order(fast)):
                raise LedgerError('checkpoint continuation differs from full replay')
        self._reader=reader
        self._base=base
        self._blob=blob
        self._signature=signature

    def bootstrap(self,admin_connect):
        raise LedgerError('checkpoint writer cannot initialize or reset scope')

    def _replay(self,cur,expected):
        return replay_suffix(self._reader,cur,self._base,expected,self._blob,self._signature)

    def audit_full(self,expected,*,reviewed=False):
        if reviewed is not True:
            raise LedgerError('explicit full audit required')
        with self._tx() as cur:
            fast,total=self._replay(cur,expected)
            full,full_total=self._reader._replay(cur,expected)
            result=_inventory(self._reader,expected,fast,total)
            if (result!=_inventory(self._reader,expected,full,full_total)
                    or _copy_order(full)!=_copy_order(fast)):
                raise LedgerError('full audit mismatch')
            return result
