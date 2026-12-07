"""PG isolated segmented continuation; no live transport."""
import json
import unittest
from unittest.mock import patch
from tools import hot_reclaim_tests as baseline
from tools.admission_tests import observation
from tools.postgres_tests import admin,client,KEY
from tools.dynamic_fifo_tests import TOKEN
from tools.manual_admission_tests import update
from delta_ledger import LedgerError
from segmented_fixture_ledger import SegmentedFixtureLedger,GlobalPin,SEGMENT_EVENTS,SEGMENT_BYTES

class SegmentTests(unittest.TestCase):
    setUp=baseline.ReclaimTests.setUp
    tearDown=baseline.ReclaimTests.tearDown
    alert=baseline.ReclaimTests.alert
    export=baseline.ReclaimTests.export
    save=baseline.ReclaimTests.save
    path=baseline.ReclaimTests.path
    checkpoint=baseline.ReclaimTests.checkpoint
    admit=baseline.ReclaimTests.admit
    settled=baseline.ReclaimTests.settled

    def segment(self,cp,**kw):
        p,b,s=cp
        options=dict(base=p,store=self.store,blob=b,signature=s,reviewed=True,synthetic_only=True)
        options.update(kw)
        return SegmentedFixtureLedger(client,self.scope,KEY,self.signer.public_key(),
                                      self.reviewer.public_key(),**options)
    def ready(self):
        cp=self.settled(); w=self.segment(cp)
        return cp,w,w.bootstrap(admin)

    def test_base_state_and_new_capacity(self):
        cp,w,p=self.ready()
        self.assertEqual(w.fifo_view(p),self.v.fifo_view(cp[0]))
        self.assertEqual(w.copy_view(p),self.v.copy_view(cp[0]))
        self.assertEqual(w.confirmation_view(p),self.v.confirmation_view(cp[0]))
        self.assertEqual(w.manual_view(p),self.v.manual_view(cp[0]))
        s=w.segment_view(p)
        self.assertEqual(s['active_events'],0)
        self.assertEqual(s['active_ciphertext_bytes'],0)
        self.assertEqual(s['event_slots_remaining'],SEGMENT_EVENTS)
        self.assertEqual(s['event_bytes_remaining'],SEGMENT_BYTES)
        print('F73_SEGMENT_METRICS '+json.dumps(s,sort_keys=True),flush=True)

    def test_crosses_simulated_old_absolute_limit(self):
        cp,w,p=self.ready()
        # Lower the old adapter limit to its actual current revision, without
        # modifying the original chain or pretending to run 16384 events.
        with patch('postgres_ledger.MAX_EVENTS',cp[0].revision):
            with self.assertRaises(LedgerError): self.admit(self.v,cp[0],1)
            q,e=self.admit(w,p,1)
        self.assertEqual(q.revision,cp[0].revision+1)
        self.assertEqual(e,2)
        self.assertEqual(w.segment_view(q)['active_events'],1)

    def test_segment_capacity_is_enforced(self):
        cp,w,p=self.ready()
        with patch('segmented_fixture_ledger.SEGMENT_EVENTS',1):
            q,_=self.admit(w,p,1)
            with self.assertRaises(LedgerError): self.admit(w,q,2)
        with patch('segmented_fixture_ledger.SEGMENT_BYTES',w.segment_view(q)['active_ciphertext_bytes']):
            with self.assertRaises(LedgerError): self.admit(w,q,2)
        self.assertEqual(w.segment_view(q)['active_events'],1)

    def test_dedup_offsets_and_reopen(self):
        cp,w,p=self.ready()
        snap=observation('B-USDT',50)
        q,e=self.admit(w,p,1,snap)
        self.assertEqual(self.admit(w,q,1,snap),(q,e))
        q,offset=w.ingest_manual(q,TOKEN,self.signer,[update(2,12)],reviewed=True)
        self.assertEqual(offset,3)
        r=self.segment(cp)
        self.assertEqual(w.manual_view(q),r.manual_view(q))
        self.assertEqual(w.fifo_view(q),r.fifo_view(q))
        self.assertFalse(r.inspect(q)['authorized_to_send'])

    def test_stale_and_wrong_format_denied(self):
        cp,w,p=self.ready()
        q,_=self.admit(w,p,1)
        for wrong in (p,cp[0],GlobalPin(q.revision,'f'*64)):
            with self.assertRaises(LedgerError): w.fifo_view(wrong)

    def test_tamper_and_archive_unavailable(self):
        cp,w,p=self.ready()
        q,_=self.admit(w,p,1)
        db=admin()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute('UPDATE f73_fixture.event SET blob=set_byte(blob,0,get_byte(blob,0)#1) WHERE scope=%s',(self.scope,))
        finally: db.close()
        with self.assertRaises(LedgerError): w.fifo_view(q)
        self.path().unlink()
        with self.assertRaises(LedgerError): self.segment(cp)

    def test_rollback_and_lost_reply(self):
        cp,w,p=self.ready()
        def rollback(stage,pin):
            if stage=='before_commit': raise OSError('fixture rollback')
        with self.assertRaises(OSError): self.admit(w,p,1,_fault=rollback)
        self.assertEqual(w.segment_view(p)['active_events'],0)
        pins=[]; snap=observation('B-USDT',50)
        def lost(stage,pin):
            if stage=='after_commit':
                pins.append(pin); raise OSError('fixture lost reply')
        with self.assertRaises(OSError): self.admit(w,p,1,snap,_fault=lost)
        self.assertEqual(self.admit(self.segment(cp),pins[0],1,snap),(pins[0],2))

    def test_no_unresolved_source_or_expired_lease(self):
        with self.assertRaises(LedgerError): self.segment(self.checkpoint())
        cp,w,p=self.ready()
        with patch.object(w,'_now',return_value=w.inspect(p)['expiry']):
            with self.assertRaises(LedgerError): self.admit(w,p,1)
        self.assertEqual(w.segment_view(p)['active_events'],0)

    def test_global_pin_beyond_legacy_format(self):
        from delta_ledger import Pin,MAX_EVENTS
        with self.assertRaises(LedgerError): Pin(MAX_EVENTS+1,'1'*64)
        self.assertEqual(GlobalPin(MAX_EVENTS+1,'1'*64).revision,MAX_EVENTS+1)
        with self.assertRaises(LedgerError): GlobalPin(2**63,'1'*64)

if __name__=='__main__': unittest.main(verbosity=2)
