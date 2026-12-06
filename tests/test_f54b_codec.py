import hashlib
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from incremental_head import RecordCodec, RecordError, TABLE, sha

class CodecTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'fixture.sqlite'; self.db=sqlite3.connect(self.path,isolation_level=None)
        self.addCleanup(self.db.close); self.db.execute('PRAGMA synchronous=FULL')
        self.c=RecordCodec('test/synthetic',bytes(range(32)))
        self.state={'version':1,'scope':'test/synthetic','epoch':0,'owner':None,'clock':100,'snapshot':'synthetic','anchors':{},'snapshot_revision':1,'journal':{'a':{'status':'acknowledged','receipts':[1]},'b':{'status':'retired_rejection','receipts':[]}}}
        self.db.execute('CREATE TABLE fenced_head (id INTEGER PRIMARY KEY,revision INTEGER,sha TEXT,blob BLOB)')
        self.db.execute('BEGIN IMMEDIATE'); self.c.create_table(self.db); self.blob=self.c.encode(self.db,1,self.state,{},{}); self.db.execute('INSERT INTO fenced_head VALUES(1,1,?,?)',(sha(self.blob),self.blob)); self.db.commit()
    def read(self):
        r,h,b=self.db.execute('SELECT revision,sha,blob FROM fenced_head').fetchone(); return self.c.read(self.db,r,h,b)
    def update(self,new):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            _,refs,old=self.read(); rev=self.db.execute('SELECT revision FROM fenced_head').fetchone()[0]+1
            blob=self.c.encode(self.db,rev,new,refs,old); self.db.execute('UPDATE fenced_head SET revision=?,sha=?,blob=?',(rev,sha(blob),blob)); self.db.commit(); return blob
        except BaseException: self.db.rollback(); raise
    def test_roundtrip(self): self.assertEqual(self.read()[0],self.state)
    def test_reuse(self):
        _,old,_=self.read(); self.state['clock']=101; self.update(self.state); _,new,_=self.read(); self.assertEqual(sum(old[k]!=new[k] for k in old),1)
    def test_add_journal(self):
        self.state['journal']['c']={'status':'intent','receipts':[]}; self.update(self.state); self.assertEqual(self.read()[0],self.state)
    def test_no_deletion(self):
        del self.state['journal']['a']; self.assertRaises(RecordError,self.update,self.state); self.assertEqual(len(self.read()[0]['journal']),2)
    def test_wrong_key(self):
        self.c=RecordCodec('test/synthetic',b'x'*32); self.assertRaises(RecordError,self.read)
    def test_wrong_scope(self):
        self.c=RecordCodec('test/other',bytes(range(32))); self.assertRaises(RecordError,self.read)
    def test_manifest_tamper(self):
        b=self.blob[:-1]+bytes([self.blob[-1]^1]); self.db.execute('UPDATE fenced_head SET sha=?,blob=?',(sha(b),b)); self.assertRaises(RecordError,self.read)
    def test_row_tamper(self):
        self.db.execute(f'UPDATE {TABLE} SET blob=randomblob(length(blob))'); self.assertRaises(RecordError,self.read)
    def test_row_deleted(self):
        self.db.execute(f'DELETE FROM {TABLE} WHERE id=(SELECT id FROM {TABLE} LIMIT 1)'); self.assertRaises(RecordError,self.read)
    def test_row_extra(self):
        self.db.execute(f'INSERT INTO {TABLE} VALUES(?,?,?)',('x',1,b'x'*28)); self.assertRaises(RecordError,self.read)
    def test_revision_tamper(self):
        self.db.execute(f'UPDATE {TABLE} SET rev=2'); self.assertRaises(RecordError,self.read)
    def test_invalid_version(self):
        self.state['version']=True; self.assertRaises(RecordError,self.update,self.state)
    def test_journal_limit(self):
        self.state['journal']={str(i):{} for i in range(4097)}; self.assertRaises(RecordError,self.update,self.state)
    def test_rollback_on_failed_head_write(self):
        self.db.execute("CREATE TRIGGER block_head BEFORE UPDATE ON fenced_head BEGIN SELECT RAISE(ABORT, 'fault injection'); END")
        self.state['clock']=101; self.assertRaises(sqlite3.IntegrityError,self.update,self.state); self.assertEqual(self.read()[0]['clock'],100)
    def test_writer_contention(self):
        other=sqlite3.connect(self.path,isolation_level=None,timeout=.05); self.addCleanup(other.close)
        self.db.execute('BEGIN IMMEDIATE')
        try: self.assertRaises(sqlite3.OperationalError,other.execute,'BEGIN IMMEDIATE')
        finally: self.db.rollback()
    @unittest.skipUnless(hasattr(os,'fork'),'POSIX process-kill fixture')
    def test_process_exit_before_commit(self):
        pid=os.fork()
        if pid==0:
            try:
                d=sqlite3.connect(self.path,isolation_level=None); d.execute('PRAGMA synchronous=FULL'); d.execute('BEGIN IMMEDIATE')
                r,h,b=d.execute('SELECT revision,sha,blob FROM fenced_head').fetchone(); state,refs,old=self.c.read(d,r,h,b); state['clock']=101; blob=self.c.encode(d,2,state,refs,old); d.execute('UPDATE fenced_head SET revision=2,sha=?,blob=?',(sha(blob),blob)); os._exit(71)
            except BaseException: os._exit(72)
        _,status=os.waitpid(pid,0); self.assertEqual(os.waitstatus_to_exitcode(status),71); self.assertEqual(self.read()[0]['clock'],100)
    def test_lost_response_after_commit(self):
        self.state['clock']=101; self.update(self.state); self.assertEqual(self.read()[0]['clock'],101); self.assertEqual(self.db.execute('SELECT revision FROM fenced_head').fetchone()[0],2)
    def test_swap_row_ciphertexts(self):
        a,b=self.db.execute(f'SELECT id,blob FROM {TABLE} LIMIT 2').fetchall(); self.db.execute(f'UPDATE {TABLE} SET blob=? WHERE id=?',(a[1],b[0])); self.assertRaises(RecordError,self.read)
    def test_disk_capacity(self):
        page_count=self.db.execute('PRAGMA page_count').fetchone()[0]; self.db.execute(f'PRAGMA max_page_count={page_count}'); self.state['snapshot']='x'*2_000_000; self.assertRaises(sqlite3.OperationalError,self.update,self.state); self.assertEqual(self.read()[0]['snapshot'],'synthetic')
    @unittest.skipUnless(hasattr(os,'fork'),'POSIX process-exit fixture')
    def test_process_exit_after_commit(self):
        pid=os.fork()
        if pid==0:
            try:
                d=sqlite3.connect(self.path,isolation_level=None); d.execute('PRAGMA synchronous=FULL'); d.execute('BEGIN IMMEDIATE')
                r,h,b=d.execute('SELECT revision,sha,blob FROM fenced_head').fetchone(); state,refs,old=self.c.read(d,r,h,b); state['clock']=102; blob=self.c.encode(d,2,state,refs,old); d.execute('UPDATE fenced_head SET revision=2,sha=?,blob=?',(sha(blob),blob)); d.commit(); os._exit(73)
            except BaseException: os._exit(74)
        _,status=os.waitpid(pid,0); self.assertEqual(os.waitstatus_to_exitcode(status),73); self.assertEqual(self.read()[0]['clock'],102)
    def test_stale_ciphertext_replay(self):
        rid=self.c._id('state','clock'); old=self.db.execute(f'SELECT rev,blob FROM {TABLE} WHERE id=?',(rid,)).fetchone(); self.state['clock']=101; self.update(self.state)
        self.db.execute(f'UPDATE {TABLE} SET rev=?,blob=? WHERE id=?',(*old,rid)); self.assertRaises(RecordError,self.read)
    def test_manifest_revision_replay(self):
        self.state['clock']=101; self.update(self.state); self.db.execute('UPDATE fenced_head SET sha=?,blob=?',(sha(self.blob),self.blob)); self.assertRaises(RecordError,self.read)
