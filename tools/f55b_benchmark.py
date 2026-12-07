"""Synthetic-only dispatch benchmark, same scanner harness as F.5.4.
Compare empty legacy vault with archived synthetic history: overhead, not
speedup versus a populated legacy journal. No real messages or credentials.
"""
import json
import logging
import time
from unittest.mock import patch

import fenced_vault
from archive_fenced_vault import ArchiveFencedVault
from operation_identity import operation_id
from state_store import save_checkpoint
from tools.f5_benchmark import run


def fixture_rows(scope, count, *, offset=0):
    if (type(count) is not int or not 2 <= count <= 4096 or count % 2
            or type(offset) is not int or offset<0 or offset%2 or offset+count>16386):
        raise ValueError('Bounded complete pairs required')
    rows = {}
    for n in range(offset // 2,(offset+count) // 2):
        mid = 1000000 + n
        ident = dict(kind='alert', key=f'OLD{n:04d}-USDT:1h', episode=f'{n+1:064x}', destination='123')
        op = operation_id(scope, ident)
        edit = dict(kind='edit', parent=op, destination='123')
        rows[op] = dict(epoch=1, identity=ident, method='sendMessage', payload={'chat_id':'123','text':'synthetic historic alert','parse_mode':'HTML'},status='acknowledged',receipts=[mid],settled_anchor=[1,'a'*64])
        rows[operation_id(scope, edit)] = dict(epoch=1,identity=edit,method='editMessageText',payload={'chat_id':'123','message_id':mid,'text':'synthetic historic edit','parse_mode':'HTML'},status='acknowledged',receipts=[mid])
    return rows


def seed_legacy(legacy, path, scope, key, source, count, **kw):
    # Explicitly synthetic fixture; no live receipts are manufactured.
    save_checkpoint(source/'alert_state.json', {'zones':{},'signal_outbox':{'version':1,'next_id':1,'items':[]}})
    store,pin = legacy.create(path,scope,key,source,**kw)
    rows=fixture_rows(scope,count)
    with store._tx() as db:
        old,head=store._read(db)
        head['epoch']=2
        head['journal']=rows
        pin=store._write(db,old,head)
    return store,pin,rows


def extend_synthetic_archive(store,pin,count,offset):
    """Fixture-only injection in a fresh isolated vault; never a production API."""
    rows=fixture_rows(store.scope,count,offset=offset)
    with store._tx() as db:
        old,head=store._read(db)
        if old!=pin or head['owner'] is not None or head['journal']:
            raise AssertionError('Fixture requires exact unowned empty journal')
        head['journal']=rows
        pin=store._write(db,old,head)
    pin,n=store.compact(pin,reviewed=True)
    if n!=count:
        raise AssertionError('Fixture compaction count mismatch')
    return pin,rows


def measure(count, *, cache_history=False, compact_history=False, compact_active_head=False, reuse_tx_evidence=False, segmented_history=False):
    if type(count) is not int or count<0 or count>16384 or count%2:
        raise ValueError('Invalid archive benchmark count')
    legacy=fenced_vault.FencedVault
    evidence={}
    class Factory:
        @classmethod
        def create(cls,path,scope,key,source,**kw):
            setup_start=time.perf_counter()
            append_seconds=[]
            initial=min(count,4096)
            _,pin,rows=seed_legacy(legacy,path,scope,key,source,initial,**kw)
            store=ArchiveFencedVault(path,scope,key,synthetic_only=True,cache_history=cache_history,compact_history=compact_history,compact_active_head=compact_active_head,reuse_tx_evidence=reuse_tx_evidence,segmented_history=segmented_history)
            pin,n=store.compact(pin,reviewed=True,migrate=True)
            if n!=initial: raise AssertionError('Initial fixture count mismatch')
            for offset in range(initial,count,4096):
                append_start=time.perf_counter()
                pin,added=extend_synthetic_archive(store,pin,min(4096,count-offset),offset)
                append_seconds.append(time.perf_counter()-append_start)
                rows.update(added)
            if len(rows)!=count or store.archived_evidence(pin)!=rows or store.inspect(pin)[1]['journal']:
                raise AssertionError('Archive capacity/evidence gate failed')
            evidence.update(store=store,rows=rows,setup_seconds=time.perf_counter()-setup_start,append_seconds=append_seconds)
            return store,pin
    with patch.object(fenced_vault,'FencedVault',Factory if count else legacy):
        result=run(64,32,20,64,atomic_fifo_completion=True,compact_head=compact_active_head)
    # run() owns the temporary workspace and has already removed it; verified
    # history on every transaction and the initial pinned evidence gate above.
    result['archived_rows']=count
    result['cache_history']=cache_history
    result['compact_history']=compact_history
    result['compact_active_head']=compact_active_head
    result['reuse_tx_evidence']=reuse_tx_evidence
    result['segmented_history']=segmented_history
    result['archive_setup_seconds']=evidence.get('setup_seconds')
    result['archive_append_seconds']=evidence.get('append_seconds',[])
    return result


def main():
    logging.disable(logging.CRITICAL)
    cases=((0,False,False,False,False,False),(128,False,False,False,False,False),
           (128,True,True,False,True,False),(128,True,True,False,True,True),
           (4096,True,True,False,True,False),(4096,True,True,False,True,True),
           (8192,True,True,False,True,False),(8192,True,True,False,True,True),
           (16384,True,True,False,True,False),(16384,True,True,False,True,True))
    for repeat in (1,2):
        for count,cached,compact,head,reuse,segmented in (cases if repeat==1 else reversed(cases)):
            result=measure(count,cache_history=cached,compact_history=compact,compact_active_head=head,reuse_tx_evidence=reuse,segmented_history=segmented)
            result['repeat']=repeat
            print('F55B_BENCHMARK '+json.dumps(result,allow_nan=False),flush=True)


if __name__=='__main__': main()
