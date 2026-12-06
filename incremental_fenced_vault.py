"""Opt-in F.5.4b synthetic adapter. Inherited FencedVault domain operations only.
No production wiring. In-place atomic migration; no second runnable vault.
"""
import base64
import tempfile
from pathlib import Path
from disaster_recovery import Receipt, VaultError
from fenced_vault import FencedVault, _anchors, _sha
from incremental_head import RecordCodec, TABLE
from session_state import restore

class IncrementalFencedVault(FencedVault):
    def __init__(self,path,scope,key,*,clock=None,synthetic_only=False):
        if synthetic_only is not True: raise VaultError('Explicit synthetic-only opt-in required')
        super().__init__(path,scope,key,clock=clock,compact_head=False)
        self.codec=RecordCodec(self.scope,self.key)

    @classmethod
    def create(cls,*args,**kwargs):
        raise VaultError('Initialize legacy synthetic fixture, then migrate explicitly')

    def _raw(self,db):
        rows=db.execute('SELECT revision,sha,blob FROM fenced_head').fetchall()
        if len(rows)!=1: raise VaultError('Missing or ambiguous head')
        rev,digest,blob=rows[0]
        return Receipt(rev,digest),blob

    def _verified(self,db):
        receipt,blob=self._raw(db)
        try: head,refs,old=self.codec.read(db,receipt.revision,receipt.sha256,blob)
        except Exception as exc: raise VaultError('Incremental head verification failed') from exc
        return receipt,head,refs,old

    def _read(self,db):
        receipt,head,_,_=self._verified(db)
        return receipt,head

    def _cas(self,db,old,blob):
        new=Receipt(old.revision+1,_sha(blob))
        cur=db.execute('UPDATE fenced_head SET revision=?,sha=?,blob=? WHERE id=1 AND revision=? AND sha=?',(new.revision,new.sha256,blob,old.revision,old.sha256))
        if cur.rowcount!=1: raise VaultError('CAS not confirmed')
        return new

    def _write(self,db,receipt,head,*,valid_until=None):
        actual,_,refs,old=self._verified(db)
        if actual!=receipt: raise VaultError('Stale transaction head')
        head['clock']=self._now(head)
        try: blob=self.codec.encode(db,receipt.revision+1,head,refs,old)
        except Exception as exc: raise VaultError('Incremental write failed') from exc
        if valid_until is not None and self._now(head)>=valid_until: raise VaultError('Ownership expired during transaction')
        new=self._cas(db,receipt,blob)
        if valid_until is not None and self._now(head)>=valid_until: raise VaultError('Ownership expired during transaction')
        return new

    def _quiescent(self,head,expected,actual,reviewed):
        if reviewed is not True or not isinstance(expected,Receipt) or expected!=actual or head['owner'] is not None:
            raise VaultError('Exact pinned unowned reviewed head required')
        if any(r['status'] not in ('acknowledged','retired_rejection') for r in head['journal'].values()): raise VaultError('Unresolved transport evidence')
        self._now(head)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            restore(root,base64.b64decode(head['snapshot'],validate=True),self.snapshot_key,self.scope+'/f3',head['snapshot_revision'])
            if _anchors(root)!=head['anchors']: raise VaultError('Restored anchors mismatch')

    def migrate_from_legacy(self,expected,*,reviewed=False):
        with self._tx() as db:
            actual,head=FencedVault._read(self,db)
            self._quiescent(head,expected,actual,reviewed)
            self.codec.create_table(db)
            blob=self.codec.encode(db,actual.revision+1,head,{}, {})
            new=self._cas(db,actual,blob)
            verified,reconstructed,_,_=self._verified(db)
            if verified!=new or reconstructed!=head: raise VaultError('Migration verification failed')
        return new

    def rollback_to_legacy(self,expected,*,reviewed=False):
        with self._tx() as db:
            actual,head,_,_=self._verified(db)
            self._quiescent(head,expected,actual,reviewed)
            blob=FencedVault._encode(self,head,actual.revision+1)
            new=self._cas(db,actual,blob)
            verified,reconstructed=FencedVault._read(self,db)
            if verified!=new or reconstructed!=head: raise VaultError('Rollback verification failed')
            db.execute(f'DROP TABLE {TABLE}') # equivalent evidence already in authenticated legacy head
        return new
