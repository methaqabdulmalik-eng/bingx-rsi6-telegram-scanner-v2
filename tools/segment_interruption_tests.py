"""Real isolated PG recovery of interrupted synthetic operations."""
import json
import unittest
from unittest.mock import patch
from tools import segment_owner_tests as baseline
from tools.admission_tests import observation
from tools.dynamic_fifo_tests import TOKEN,P,V
from tools.manual_admission_tests import update
from delta_ledger import LedgerError,sha
from attempt_postgres_ledger import evidence_body
from attempt_replay import operation_id
from segment_owner_fixture import owner_view
from segment_interruption_fixture import recovery_view
from segment_history_fixture import audit_history
from timing_edit_ledger import edit_id
from operation_identity import alert_text

NEW=baseline.NEW

class InterruptionTests(unittest.TestCase):
    setUp=baseline.OwnerTests.setUp
    tearDown=baseline.OwnerTests.tearDown
    alert=baseline.OwnerTests.alert
    export=baseline.OwnerTests.export
    save=baseline.OwnerTests.save
    path=baseline.OwnerTests.path
    checkpoint=baseline.OwnerTests.checkpoint
    admit=baseline.OwnerTests.admit
    settled=baseline.OwnerTests.settled
    segment=baseline.OwnerTests.segment
    ready=baseline.OwnerTests.ready
    turn=baseline.OwnerTests.turn
    reopen=baseline.OwnerTests.reopen
    guarded=baseline.OwnerTests.guarded
    controller=baseline.OwnerTests.controller
    attempt=baseline.OwnerTests.attempt
    child=baseline.OwnerTests.child
    stop=staticmethod(baseline.OwnerTests.stop)
    registered=baseline.OwnerTests.registered

    def active(self):
        cp,w,p,old=self.registered()
        p,_=self.admit(w,p,1,observation('B-USDT'))
        c=self.controller(cp,w,p); c.advance(TOKEN,reviewed=True)
        return cp,w,c,old

    def recover(self,w,p,old):
        new=self.child(); self.stop(old.process)
        expiry=w.inspect(p)['expiry']
        with patch.object(w,'_now',return_value=expiry):
            q=old.recover_owner(w,p,new,NEW,120000,reviewed=True)
        return q,expiry,new

    def new_attempt(self,w,p,kind,chat,**kw):
        with w._tx() as cur: s=w._replay(cur,p)[0]['attempt_state']
        d=next(x for x in s.destinations if x.chat==chat)
        g=d.generation+(kind=='intent')
        cmd=dict(kind='checkpoint',action='attempt',epoch=2,token=NEW,
                 event_kind=kind,destination=chat,generation=g,
                 operation=operation_id(s,d,g),payload_sha=d.payload_sha,**kw)
        if kind in ('ack','unknown','confirmed_rejection'):
            cmd['evidence']=sha(b'fixture')
            cmd['signature']=self.signer.sign(evidence_body(self.scope,p,cmd)).hex()
        return w.append(p,cmd)

    def phase(self,w,p,chat):
        return next(d['attempt']['phase'] for d in w.inspect(p)['destinations'] if d['chat']==chat)

    def expose_manual(self,w,p,cmd):
        return w.append(p,dict({k:cmd[k] for k in ('kind','action','epoch','token','op')},phase='expose'))

    def test_alert_unknown_not_resent_other_destination_completes(self):
        cp,w,c,old=self.active()
        self.attempt(c,'intent',P); self.attempt(c,'expose',P)
        p=c.pin; q,at,new=self.recover(w,p,old)
        self.assertEqual(self.phase(w,q,P),'uncertain')
        self.assertEqual(self.phase(w,q,V),'pending')
        with patch.object(w,'_now',return_value=at+1):
            with self.assertRaises(LedgerError): self.new_attempt(w,q,'intent',P)
            for k in ('intent','expose'): q=self.new_attempt(w,q,k,V)
            q=self.new_attempt(w,q,'ack',V,message_id=502)
            q=w.quarantine(q,NEW,reviewed=True)
        view=w.fifo_view(q)
        self.assertEqual(view['held']['2']['attempt']['destinations'][0]['attempt']['message_id'],502)
        self.assertEqual(view['blocked']['b-usdt|1h'],'2')
        recovered=recovery_view(self.segment(cp),q)
        self.assertEqual(recovered['recoveries'][0]['changes'][0]['result'],'uncertain')
        self.assertFalse(recovered['authorized_to_send'])
        self.assertEqual(owner_view(w,q)['epoch'],2)
        audit_history(w,q,reviewed=True)
        print('F74_INTERRUPTION_METRICS '+json.dumps(dict(epoch=2,unknown_alerts=1,
              other_destination_receipts=1,quarantined_heads=1,authorized_to_send=False)),flush=True)

    def test_unexposed_intent_new_generation_preserves_ack(self):
        cp,w,c,old=self.active()
        self.attempt(c,'intent',V); self.attempt(c,'expose',V)
        self.attempt(c,'ack',V,message_id=502)
        self.attempt(c,'intent',P); p=c.pin
        old_dest=next(d for d in w.inspect(p)['destinations'] if d['chat']==P)
        q,at,new=self.recover(w,p,old)
        self.assertEqual(self.phase(w,q,P),'pending')
        self.assertEqual(self.phase(w,q,V),'acknowledged')
        with patch.object(w,'_now',return_value=at+1):
            q=self.new_attempt(w,q,'intent',P)
            dest=next(d for d in w.inspect(q)['destinations'] if d['chat']==P)
            self.assertGreater(dest['generation'],old_dest['generation'])
            self.assertNotEqual(dest['operation'],old_dest['operation'])
            q=self.new_attempt(w,q,'expose',P)
            q=self.new_attempt(w,q,'ack',P,message_id=501)
            q=w.settle(q,NEW,reviewed=True)
        self.assertEqual(w.fifo_view(q)['history']['2']['receipts'][V]['message_id'],502)

    def test_exposed_copy_unknown_no_recopied_message(self):
        cp,w,p,old=self.registered()
        p,_=w.ingest_manual(p,TOKEN,self.signer,[update(2,12)],reviewed=True)
        cmd=w.next_copy(p,TOKEN)[0]; p=w.append(p,cmd); p=self.expose_manual(w,p,cmd)
        q,at,new=self.recover(w,p,old)
        records=w.manual_view(q)['state']['manual']['records']
        self.assertEqual(records['12']['status'],'uncertain')
        self.assertNotIn('destination_id',records['12'])
        self.assertIsNone(w.copy_view(q)['active'])
        with patch.object(w,'_now',return_value=at+1):
            self.assertIsNone(w.next_copy(q,NEW))
            conf=w.next_confirmation(q,NEW)
        self.assertIn('uncertain',conf['payload']['text'])
        self.assertEqual(recovery_view(w,q)['recoveries'][0]['changes'][0]['target'],'copy')

    def test_unexposed_manual_copy_failed_without_automatic_retry(self):
        cp,w,p,old=self.registered()
        p,_=w.ingest_manual(p,TOKEN,self.signer,[update(2,12)],reviewed=True)
        cmd=w.next_copy(p,TOKEN)[0]; p=w.append(p,cmd)
        q,at,new=self.recover(w,p,old)
        self.assertEqual(w.manual_view(q)['state']['manual']['records']['12']['status'],'failed')
        with patch.object(w,'_now',return_value=at+1):
            self.assertIsNone(w.next_copy(q,NEW))

    def test_exposed_confirmation_preserves_copy_receipt(self):
        cp,w,p,old=self.registered()
        p,_=w.ingest_manual(p,TOKEN,self.signer,[update(2,12)],reviewed=True)
        cmd=w.next_copy(p,TOKEN)[0]; p=w.append(p,cmd); p=self.expose_manual(w,p,cmd)
        ack=dict({k:cmd[k] for k in ('kind','action','epoch','token','op')},phase='ack',
                 outcome=dict(kind='ack',receipts=[601]))
        ack['signature']=self.signer.sign(evidence_body(self.scope,p,ack)).hex()
        p=w.append(p,ack); conf=w.next_confirmation(p,TOKEN)
        p=w.append(p,conf); p=self.expose_manual(w,p,conf)
        q,at,new=self.recover(w,p,old)
        self.assertEqual(w.confirmation_view(q)['confirmations'][cmd['op']]['phase'],'unknown')
        self.assertEqual(w.manual_view(q)['state']['manual']['records']['12']['destination_id'],601)
        with patch.object(w,'_now',return_value=at+1):
            self.assertIsNone(w.next_confirmation(q,NEW))
            self.assertIsNone(w.next_copy(q,NEW))

    def test_exposed_edit_unknown_initial_receipts_remain(self):
        cp,w,c,old=self.active()
        for chat,mid in ((P,501),(V,502)):
            self.attempt(c,'intent',chat); self.attempt(c,'expose',chat)
            self.attempt(c,'ack',chat,message_id=mid)
        p=c.pin; d=next(x for x in w.inspect(p)['destinations'] if x['chat']==P)
        text=alert_text(w.fifo_view(p)['bound_head']['record']).replace(
            'Send Time: Pending','Send Time: 12:00:00.001').replace('Total Delay: Pending','Total Delay: 10 ms')
        cmd=dict(kind='checkpoint',action='timing_edit',epoch=1,token=TOKEN,phase='intent',
                 parent=d['operation'],edit=edit_id(self.scope,d['operation']),chat=P,
                 payload=dict(chat_id=P,message_id=501,text=text,parse_mode='HTML'))
        p=w.append(p,cmd); del cmd['payload']; cmd['phase']='expose'; p=w.append(p,cmd)
        q,at,new=self.recover(w,p,old)
        self.assertEqual(w.edit_view(q)[cmd['edit']]['phase'],'unknown')
        self.assertTrue(w.inspect(q)['initial_acks_complete'])
        with patch.object(w,'_now',return_value=at+1): q=w.settle(q,NEW,reviewed=True)
        self.assertEqual(w.fifo_view(q)['history']['2']['receipts'][P]['message_id'],501)

    def test_recovery_lost_reply_and_old_token_fenced(self):
        cp,w,c,old=self.active()
        self.attempt(c,'intent',P); self.attempt(c,'expose',P)
        p=c.pin; new=self.child(); expiry=w.inspect(p)['expiry']; self.stop(old.process); pins=[]
        def lost(stage,pin):
            if stage=='after_commit': pins.append(pin); raise OSError('lost recovery reply')
        with patch.object(w,'_now',return_value=expiry):
            with self.assertRaises(OSError):
                old.recover_owner(w,p,new,NEW,120000,reviewed=True,_fault=lost)
            with self.assertRaises(LedgerError):
                old.recover_owner(w,p,new,NEW,120000,reviewed=True)
            with self.assertRaises(LedgerError):
                w.admit(pins[0],TOKEN,'b'*64,observation('C-USDT'),reviewed=True)
        r=self.segment(cp)
        self.assertEqual(owner_view(r,pins[0])['epoch'],2)
        self.assertEqual(self.phase(r,pins[0],P),'uncertain')
        self.assertEqual(len(recovery_view(r,pins[0])['recoveries']),1)
        audit_history(r,pins[0],reviewed=True)

if __name__=='__main__': unittest.main(verbosity=2)
