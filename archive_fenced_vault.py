"""F.5.5b candidate adapter for exact baseline 9277697. Synthetic-only.
Not wired into scanner main; never use on production state. Independent pins and
trusted host remain prerequisites. No automatic migration, takeover or rollback.
"""
import base64
from contextlib import contextmanager
import hashlib
import tempfile
from types import MappingProxyType
from pathlib import Path
from disaster_recovery import Receipt, VaultError
from fenced_vault import FencedVault, MAX_HEAD, _anchors, _verified_checkpoints
from session_state import restore, NAMES
from journal_archive import _validate
from journal_compaction_plan import build_plan, PlanError
from journal_history import History
from segmented_history import SegmentedHistory


class ArchiveFencedVault(FencedVault):
    def __init__(self,path,scope,key,*,clock=None,synthetic_only=False,cache_history=False,compact_history=False,compact_active_head=False, reuse_tx_evidence=False, segmented_history=False):
        if synthetic_only is not True: raise VaultError('Explicit synthetic-only opt-in required')
        if type(compact_active_head) is not bool: raise VaultError('Invalid active head compression option')
        super().__init__(path,scope,key,clock=clock,compact_head=compact_active_head)
        self.legacy=FencedVault(path,scope,key,clock=self.clock,compact_head=False)
        if type(cache_history) is not bool: raise VaultError('Invalid history cache option')
        self.cache_history=cache_history
        if type(reuse_tx_evidence) is not bool or (reuse_tx_evidence and not cache_history):
            raise VaultError('Transaction reuse requires verified history index')
        self.reuse_tx_evidence=reuse_tx_evidence
        self._tx_evidence={}
        if type(compact_history) is not bool: raise VaultError('Invalid history compression option')
        if type(segmented_history) is not bool or (segmented_history and not cache_history):
            raise VaultError('Segmented history requires verified index')
        self.segmented_history=segmented_history
        self.history=(SegmentedHistory if segmented_history else History)(scope,self.key,compact=compact_history)

    def _aad(self,rev):
        # Old readers cannot authenticate the new head, even if they ignore fields.
        domain='F.5.5b.6-segmented' if self.segmented_history else 'F.5.5b'
        return f'{domain}/{self.scope}/{rev}'.encode('ascii')

    @classmethod
    def create(cls,*args,**kwargs):
        raise VaultError('Use explicit migration of an unowned synthetic fixture')

    def begin(self,*args,**kwargs):
        raise VaultError('Legacy nonlogical transport is forbidden in archive mode')

    def _verified_head(self,db):
        pin,head=super()._read(db)
        if self.cache_history:
            index=self.history.index(db,head.get('history'))
            self.history.check_index(head['journal'],index)
        else:
            index=self.history.read(db,head.get('history'))
            self.history.check_active(head['journal'],index)
        return pin,head,index

    @contextmanager
    def _tx(self):
        with super()._tx() as db:
            if self.reuse_tx_evidence:
                self._tx_evidence[db]=None
            try:
                yield db
            finally:
                self._tx_evidence.pop(db,None)

    def _read(self,db):
        try:
            pin,head,_=self._verified_head(db)
            if db in self._tx_evidence:
                # Save immutable metadata, never the mutable returned head.
                self._tx_evidence[db]=(pin,MappingProxyType(dict(head['history'])),
                    MappingProxyType(dict.fromkeys(head['journal'])))
            return pin,head
        except Exception as exc:
            if db in self._tx_evidence: self._tx_evidence[db]=None
            raise VaultError('Archive head verification failed') from exc

    def _recheck_write(self,db,receipt,head,cached):
        pin,ref,old_ids=cached
        if not db.in_transaction or pin!=receipt or ref!=head.get('history'):
            raise VaultError('Unexpected archive reference change')
        # Re-read actual ciphertext, not just SQLite metadata. Its digest must
        # match the previously authenticated receipt in this exact transaction.
        rows=db.execute('SELECT revision,sha,blob FROM fenced_head').fetchall()
        if len(rows)!=1: raise VaultError('Missing or ambiguous head')
        rev,sha,blob=rows[0]
        if (Receipt(rev,sha)!=pin or not isinstance(blob,bytes)
                or not 28<=len(blob)<=MAX_HEAD+28
                or hashlib.sha256(blob).hexdigest()!=pin.sha256):
            raise VaultError('Head digest mismatch')
        # Full archive ciphertext SHA check, even if the index is warm.
        index=self.history.index(db,dict(ref))
        self.history.check_index(head['journal'],index,old_active=old_ids)

    def _write(self,db,receipt,head,*,valid_until=None):
        cached=self._tx_evidence.get(db)
        if db in self._tx_evidence: self._tx_evidence[db]=None
        if cached is not None:
            try:
                self._recheck_write(db,receipt,head,cached)
            except Exception as exc: raise VaultError('Transaction evidence verification failed') from exc
            return super()._write(db,receipt,head,valid_until=valid_until)
        try: actual,old,evidence=self._verified_head(db)
        except Exception as exc: raise VaultError('Archive head verification failed') from exc
        if actual!=receipt or old['history']!=head.get('history'):
            raise VaultError('Unexpected archive reference change')
        try:
            if self.cache_history:
                self.history.check_index(head['journal'],evidence,old_active=old['journal'])
            else:
                rows=self.history.read(db,old['history'])
                self.history.check_active(head['journal'],rows,old_active=old['journal'])
        except PlanError as exc: raise VaultError('Historical admission denied') from exc
        return super()._write(db,receipt,head,valid_until=valid_until)

    def _compaction_plan(self,pin,head,reviewed):
        if reviewed is not True or head['owner'] is not None: raise VaultError('Exact unowned reviewed head required')
        self._now(head)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            restore(root,base64.b64decode(head['snapshot'],validate=True),self.snapshot_key,self.scope+'/f3',head['snapshot_revision'])
            anchors,checkpoints=_verified_checkpoints(root)
            if anchors!=head['anchors']: raise VaultError('Restored anchors mismatch')
            # Strict validator used by the existing authenticated terminal export.
            _validate(self.scope,head['journal'])
            try:
                return build_plan(self.scope,{'revision':pin.revision,'sha256':pin.sha256},head,checkpoints[NAMES[0]],reviewed=True,synthetic_only=True)
            except PlanError as exc: raise VaultError('Compaction plan rejected') from exc

    def compact(self,expected,*,reviewed=False,migrate=False):
        if not isinstance(expected,Receipt) or reviewed is not True or type(migrate) is not bool:
            raise VaultError('Exact pin and explicit review required')
        with self._tx() as db:
            actual,head=self.legacy._read(db) if migrate else self._read(db)
            if expected!=actual: raise VaultError('Stale head pin')
            plan=self._compaction_plan(actual,head,reviewed)
            selected=plan['rows']
            if not selected: raise VaultError('No eligible journal rows')
            try:
                if migrate: self.history.init(db)
                ref,rows=self.history.append(db,None if migrate else head['history'],selected)
                head['journal']={op:r for op,r in head['journal'].items() if op not in selected}
                head['history']=ref
                self.history.check_active(head['journal'],rows)
                # Bypass normal writer only here: intentional archive-ref change
                # and removal occur in the same SQLite transaction as head CAS.
                new=super()._write(db,actual,head)
                confirmed,reopened=self._read(db)
                if confirmed!=new or reopened!=head: raise VaultError('Compaction verification failed')
            except PlanError as exc: raise VaultError('Compaction failed') from exc
        return new,len(selected)

    def archived_evidence(self,expected):
        if not isinstance(expected,Receipt): raise VaultError('Exact pin required')
        with self._tx() as db:
            actual,head=self._read(db)
            if actual!=expected: raise VaultError('Stale head pin')
            return self.history.read(db,head['history'])
