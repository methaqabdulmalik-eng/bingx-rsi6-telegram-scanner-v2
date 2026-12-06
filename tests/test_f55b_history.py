import copy
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from journal_compaction_plan import PlanError, operation_id
from journal_history import History, TABLE

SCOPE='fixture/f55b'; KEY=bytes(range(32))

def pair(n=1):
    i={'kind':'alert','key':'BTC-USDT:1h','episode':f'{n:064x}','destination':'123'}; op=operation_id(SCOPE,i)
    j={'kind':'edit','parent':op,'destination':'123'}; edit=operation_id(SCOPE,j)
    return {op:{'epoch':1,'identity':i,'method':'sendMessage','payload':{'chat_id':'123','text':'test','parse_mode':'HTML'},'status':'acknowledged','receipts':[n],'settled_anchor':[1,'a'*64]},edit:{'epoch':1,'identity':j,'method':'editMessageText','payload':{'chat_id':'123','message_id':n,'text':'test edit','parse_mode':'HTML'},'status':'acknowledged','receipts':[n]}}

class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'vault.db'; self.db=sqlite3.connect(self.path,isolation_level=None); self.addCleanup(self.db.close)
        self.h=History(SCOPE,KEY); self.db.execute('BEGIN IMMEDIATE'); self.h.init(self.db); self.db.execute('CREATE TABLE head (id INTEGER PRIMARY KEY, data TEXT)'); self.db.execute("INSERT INTO head VALUES(1,'old')"); self.ref,self.rows=self.h.append(self.db,None,pair()); self.db.commit()
    def read(self): return self.h.read(self.db,self.ref)
    def test_reopen(self):
        with sqlite3.connect(self.path) as d: self.assertEqual(self.h.read(d,self.ref),pair())
    def test_append(self):
        self.db.execute('BEGIN IMMEDIATE'); ref,rows=self.h.append(self.db,self.ref,pair(2)); self.db.commit(); self.assertEqual(rows,{**pair(),**pair(2)}); self.assertEqual(ref['count'],4); self.assertEqual(self.h.read(self.db,ref),rows)
    def test_stale_ref(self):
        self.db.execute('BEGIN IMMEDIATE'); self.h.append(self.db,self.ref,pair(2)); self.db.commit()
        with self.assertRaises(PlanError): self.read()
    def test_wrong_key(self):
        with self.assertRaises(PlanError): History(SCOPE,bytes(32)).read(self.db,self.ref)
    def test_wrong_scope(self):
        with self.assertRaises(PlanError): History('other/scope',KEY).read(self.db,self.ref)
    def test_tamper(self):
        b=self.db.execute(f'SELECT blob FROM {TABLE}').fetchone()[0]; self.db.execute(f'UPDATE {TABLE} SET blob=?',(b[:-1]+bytes([b[-1]^1]),))
        with self.assertRaises(PlanError): self.read()
    def test_missing(self):
        self.db.execute(f'DELETE FROM {TABLE}')
        with self.assertRaises(PlanError): self.read()
    def test_count(self):
        with self.assertRaises(PlanError): self.h.read(self.db,{**self.ref,'count':3})
    def test_identity_reentry(self):
        with self.assertRaises(PlanError): self.h.check_active(pair(),self.rows)
    def test_parent_reentry(self):
        with self.assertRaises(PlanError): self.h.check_active({'new':{'identity':{'parent':next(iter(self.rows))}}},self.rows)
    def test_target_reentry(self):
        with self.assertRaises(PlanError): self.h.check_active({'new':{'method':'editMessageText','payload':{'chat_id':123,'message_id':1}}},self.rows)
    def test_other_target(self): self.h.check_active(pair(2),self.rows)
    def test_late_ack_evidence_not_discarded(self):
        row=next(iter(pair(2).values())); row['receipts']=[1]; self.h.check_active({operation_id(SCOPE,row['identity']):row},self.rows)
    def test_removal_outside_compaction(self):
        with self.assertRaises(PlanError): self.h.check_active({},self.rows,old_active=pair(2))
    def test_duplicate_archive(self):
        with self.assertRaises(PlanError): self.h.append(self.db,self.ref,pair())
    def test_incomplete_pair(self):
        with self.assertRaises(PlanError): self.h.append(self.db,self.ref,{next(iter(pair(2))):next(iter(pair(2).values()))})
    def test_uncertain(self):
        p=pair(2); next(iter(p.values()))['status']='uncertain'
        with self.assertRaises(PlanError): self.h.append(self.db,self.ref,p)
    def test_rollback(self):
        self.db.execute('BEGIN IMMEDIATE'); self.h.append(self.db,self.ref,pair(2)); self.db.execute("UPDATE head SET data='new'"); self.db.rollback(); self.assertEqual(self.read(),pair()); self.assertEqual(self.db.execute('SELECT data FROM head').fetchone()[0],'old')
    @unittest.skipUnless(hasattr(os,'fork'),'POSIX crash fixture')
    def test_crash_before_commit(self):
        pid=os.fork()
        if pid==0:
            try:
                d=sqlite3.connect(self.path,isolation_level=None); d.execute('BEGIN IMMEDIATE'); self.h.append(d,self.ref,pair(2)); d.execute("UPDATE head SET data='new'"); os._exit(0)
            except BaseException: os._exit(1)
        _,status=os.waitpid(pid,0); self.assertEqual(os.waitstatus_to_exitcode(status),0); self.assertEqual(self.read(),pair()); self.assertEqual(self.db.execute('SELECT data FROM head').fetchone()[0],'old')
    def test_full_capacity(self):
        from unittest.mock import patch
        with patch('journal_history.MAX_ROWS',2):
            with self.assertRaises(PlanError): self.h.append(self.db,self.ref,pair(2))
        self.assertEqual(self.read(),pair())
    def test_full_byte_capacity(self):
        from unittest.mock import patch
        with patch('journal_history.MAX_BYTES',len(__import__('journal_compaction_plan').canonical(self.rows))):
            with self.assertRaises(PlanError): self.h.append(self.db,self.ref,pair(2))
        self.assertEqual(self.read(),pair())

if __name__=='__main__': unittest.main()
