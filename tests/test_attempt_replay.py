import unittest
from attempt_replay import initialize, apply, operation_id, ready_for_settlement

OWNER = 'a'*64
EPISODE = 'b'*64
PROOF = 'c'*64

class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.state = initialize('fixture/retry', EPISODE, 1, OWNER, 100000, 0,
                                {'123':'d'*64, '-100456':'e'*64})
        self.proofs = []

    def event(self, kind, chat='123', at=None, **kw):
        s = self.state
        d = next(d for d in s.destinations if d.chat == chat)
        gen = d.generation + (kind == 'intent')
        e = dict(kind=kind,scope=s.scope,episode=s.episode,epoch=s.epoch,owner=s.owner,
                 at=s.clock_ms+1 if at is None else at,destination=chat,
                 operation=operation_id(s,d,gen),generation=gen,payload_sha=d.payload_sha)
        if kind in ('ack','unknown','confirmed_rejection'): e['evidence']=PROOF
        e.update(kw)
        return e

    def verify(self,e):
        self.proofs.append(e.copy())
        return e['evidence']==PROOF

    def send(self, kind, chat='123', **kw):
        self.state=apply(self.state,self.event(kind,chat,**kw),verify_evidence=self.verify)

    def exposed(self, chat='123'):
        self.send('intent',chat); self.send('expose',chat)

    def dest(self, chat='123'):
        return next(d for d in self.state.destinations if d.chat==chat)

    def reject(self, e, verifier=None):
        old=self.state
        with self.assertRaises(ValueError): apply(old,e,verify_evidence=verifier or self.verify)
        self.assertIs(self.state,old)

    def test_independent_destination_on_unknown(self):
        self.exposed(); self.send('unknown'); self.exposed('-100456')
        self.send('ack','-100456',message_id=2)
        self.assertEqual(self.dest().attempt.phase,'uncertain')
        self.assertEqual(self.dest('-100456').attempt.phase,'acknowledged')
        self.assertFalse(ready_for_settlement(self.state))
        self.reject(self.event('intent'))

    def test_settlement_requires_both_initial_acks(self):
        self.exposed(); self.send('ack',message_id=1)
        self.assertFalse(ready_for_settlement(self.state))
        self.exposed('-100456'); self.send('ack','-100456',message_id=1)
        self.assertTrue(ready_for_settlement(self.state))
        self.reject(self.event('intent'))

    def test_retry_bound_and_new_identity(self):
        self.exposed(); old=self.dest().operation
        self.send('confirmed_rejection',retry_after_ms=500)
        self.reject(self.event('intent',at=self.state.clock_ms+499))
        self.send('intent',at=self.state.clock_ms+500)
        self.assertNotEqual(self.dest().operation,old)
        self.reject(self.event('expose',operation=old))

    def test_cancel_does_not_reuse_operation_id(self):
        self.send('intent'); old=self.dest().operation
        self.send('cancel_before_exposure'); self.send('intent')
        self.assertNotEqual(self.dest().operation,old)
        self.assertEqual(self.dest().attempt.number,1)

    def test_rejection_needs_verified_evidence(self):
        self.exposed(); e=self.event('confirmed_rejection',retry_after_ms=0)
        self.reject(e,lambda e:False)
        self.assertEqual(self.dest().attempt.phase,'exposed')

    def test_ack_needs_verified_evidence(self):
        self.exposed(); self.reject(self.event('ack',message_id=2),lambda e:False)

    def test_wrong_binding(self):
        for field,value in [('scope','other'),('episode','0'*64),('owner','0'*64),
                            ('epoch',True),('generation',True),('payload_sha','0'*64),
                            ('operation','0'*64),('destination','999')]:
            with self.subTest(field=field): self.reject(self.event('intent',**{field:value}))

    def test_regressed_clock_and_expired_owner(self):
        self.send('intent'); self.reject(self.event('expose',at=0))
        self.reject(self.event('expose',at=100000))

    def test_evidence_must_not_be_missing(self):
        self.exposed(); e=self.event('unknown'); del e['evidence']; self.reject(e)

    def test_no_ack_before_exposure(self):
        self.send('intent'); self.reject(self.event('ack',message_id=2))

    def test_wrong_retry_bounds(self):
        self.exposed()
        for delay in [-1,True,86400001]:
            self.reject(self.event('confirmed_rejection',retry_after_ms=delay))

    def test_four_confirmed_rejections_exhaust(self):
        for _ in range(4):
            self.exposed(); self.send('confirmed_rejection',retry_after_ms=0)
        self.assertEqual(self.dest().attempt.phase,'exhausted')
        self.reject(self.event('intent'))
        self.exposed('-100456'); self.send('ack','-100456',message_id=99)
        self.assertEqual(self.dest('-100456').attempt.phase,'acknowledged')

    def test_evidence_is_bound_to_event_not_just_digest(self):
        self.exposed(); e=self.event('ack',message_id=2)
        self.reject(e,lambda ev: ev['message_id']==3 and ev['operation']==e['operation'])
        self.assertEqual(self.dest().attempt.phase,'exposed')

if __name__=='__main__': unittest.main()
