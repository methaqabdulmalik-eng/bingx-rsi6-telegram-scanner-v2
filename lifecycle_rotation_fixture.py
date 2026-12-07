"""F.7c.3.5 reviewed synthetic lifecycle entry preflight.

Rotate only before unsigned new work; exact signed outcomes are never
rebound, retried or moved to another pin. Durable append guard remains
authoritative. No transport or worker ownership change.
"""
import copy
import threading
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
import segmented_fixture_ledger as segment
from segmented_fixture_ledger import GlobalPin,SegmentedFixtureLedger,GLOBAL_LIMIT
from rotating_segment_ledger import RotatingSegmentLedger,rotate
from segment_history_fixture import audit_history
from completion_capacity_fixture import obligations,_enabled,UNIT
from delta_ledger import LedgerError,canonical,sha,hex64,MAX_EVENT_BYTES
from signal_outbox import validate_snapshot,validate_outbox
from delivery_state import SESSION_ID
from lease_boundary_fixture import boundary,LeaseDeferred

class LifecycleRotationController:
    def __init__(self,w,expected,reviewer,admin_connect,reopen,*,reviewed=False):
        if (reviewed is not True or type(w) not in (SegmentedFixtureLedger,RotatingSegmentLedger)
                or type(expected) is not GlobalPin or not callable(reopen)
                or not callable(admin_connect) or not isinstance(reviewer,Ed25519PrivateKey)
                or reviewer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=
                   w.reviewer_key.public_bytes(Encoding.Raw,PublicFormat.Raw)):
            raise LedgerError('explicit synthetic lifecycle review required')
        audit_history(w,expected,reviewed=True)
        with w._tx() as cur:
            w._replay(cur,expected)
            if not _enabled(cur,w.scope):
                raise LedgerError('completion guard required')
        self.w=w; self.pin=expected; self.reviewer=reviewer
        self.admin_connect=admin_connect; self.reopen=reopen
        self.stopped=False; self._lock=threading.RLock()

    def _run(self,reviewed,fn):
        if reviewed is not True: raise LedgerError('explicit synthetic lifecycle command required')
        with self._lock:
            if self.stopped: raise LedgerError('controller stopped; exact reviewed reopen required')
            try: return fn()
            except LeaseDeferred:
                # Deterministic precommit denial: keep controller usable for
                # existing receipt/cancel, never auto-repeat the refused work.
                raise
            except BaseException:
                self.stopped=True
                raise

    def _plan(self,cmd,*,activation=False):
        if type(cmd) is not dict or 'at' in cmd or 'signature' in cmd:
            raise LedgerError('only unsigned new lifecycle work may rotate')
        with self.w._tx() as cur:
            state,total=self.w._replay(cur,self.pin)
            if not _enabled(cur,self.w.scope): raise LedgerError('completion guard missing')
            at=self.w._now(cur)
            event=dict(copy.deepcopy(cmd),at=at)
            self.w._apply_event(state,event,self.pin)
            if len(canonical(event))>MAX_EVENT_BYTES:
                raise LedgerError('event capacity exceeded')
            budget=obligations(self.w.scope,state)
            # One possible cancel-before-exposure cycle requires two
            # more slots. More cancellations may be safely refused.
            slack=2 if activation and budget['alert_events'] else 0
            slots=1+budget['reserved_events']+slack
            bytes_needed=slots*UNIT
            if (slots>segment.SEGMENT_EVENTS or bytes_needed>segment.SEGMENT_BYTES
                    or self.pin.revision+slots>GLOBAL_LIMIT):
                raise LedgerError('lifecycle cannot fit in an empty segment')
            used=self.pin.revision-self.w._active_revision()
            return (segment.SEGMENT_EVENTS-used>=slots
                    and segment.SEGMENT_BYTES-total>=bytes_needed)

    def _prepare(self,build,*,activation=False,_rotation_fault=None):
        cmd=build()
        if cmd is None: return None
        if self._plan(cmd,activation=activation): return cmd
        if self.pin.revision==self.w._active_revision():
            raise LedgerError('empty segment cannot fit lifecycle')
        new=rotate(self.w,self.pin,self.reviewer,self.admin_connect,
                   reviewed=True,_fault=_rotation_fault)
        candidate=self.reopen(new)
        if (type(candidate) is not RotatingSegmentLedger or candidate.scope!=self.w.scope
                or candidate._base!=self.w._base or candidate.key!=self.w.key
                or candidate._rotation!=new or candidate._anchor!=new.digest):
            raise LedgerError('exact rotated writer required')
        audit_history(candidate,new,reviewed=True)
        from mandatory_witness_fixture import carry_binding
        carry_binding(self.w,candidate,new)
        self.w=candidate; self.pin=new
        rebuilt=build()
        # Provider clock may change a manual batch; never substitute work.
        if rebuilt!=cmd or not self._plan(rebuilt,activation=activation):
            raise LedgerError('lifecycle changed or capacity unavailable after rotation')
        return rebuilt

    def renew(self,token,ttl,*,reviewed=False,_rotation_fault=None,_fault=None):
        # Renew only at a safe boundary. A fresh signed outcome must never
        # be invalidated by an intervening heartbeat or implicit retry.
        from segment_lease_fixture import renewal_command
        def run():
            cmd=self._prepare(lambda:renewal_command(self.w,self.pin,token,ttl),
                              _rotation_fault=_rotation_fault)
            self.pin=self.w.append(self.pin,cmd,_fault=_fault)
            return self.pin
        return self._run(reviewed,run)

    def tick(self,token,*,reviewed=False,_fault=None,_rotation_fault=None):
        def run():
            status=boundary(self,token,tick=True,_fault=_fault,_rotation_fault=_rotation_fault)
            return self.pin,status
        return self._run(reviewed,run)

    def _advance_command(self,token):
        with self.w._tx() as cur:
            state,_=self.w._replay(cur,self.pin)
            q=state['fifo']; validate_outbox(q)
            if not q['items']: return None
            e=q['items'][0]
            return dict(kind='checkpoint',action='advance_fifo',epoch=state['epoch'],
                        token=token,entry_id=e['id'],head_sha=sha(canonical(e)))

    def advance(self,token,*,reviewed=False,_rotation_fault=None,_fault=None):
        def run():
            boundary(self,token)
            cmd=self._prepare(lambda:self._advance_command(token),activation=True,
                              _rotation_fault=_rotation_fault)
            if cmd is None: return None
            self.pin=self.w.append(self.pin,cmd,_fault=_fault)
            return self.pin
        return self._run(reviewed,run)

    def _manual_intent(self,token,confirmation):
        if confirmation: return self.w.next_confirmation(self.pin,token)
        item=self.w.next_copy(self.pin,token)
        return item[0] if item else None

    def start_manual(self,token,*,confirmation=False,reviewed=False,
                     _rotation_fault=None,_fault=None):
        def run():
            boundary(self,token)
            cmd=self._prepare(lambda:self._manual_intent(token,confirmation),
                              _rotation_fault=_rotation_fault)
            if cmd is None: return None
            self.pin=self.w.append(self.pin,cmd,_fault=_fault)
            return self.pin,copy.deepcopy(cmd)
        return self._run(reviewed,run)

    def admit(self,token,sid,snapshot,*,reviewed=False,_rotation_fault=None,_fault=None):
        def run():
            if not hex64(sid): raise LedgerError('stable submission ID required')
            snap=copy.deepcopy(snapshot); validate_snapshot(snap)
            def build():
                with self.w._tx() as cur:
                    state,_=self.w._replay(cur,self.pin)
                    self.w._guard_event(state,dict(at=self.w._now(cur),epoch=state['epoch'],token=token))
                    if sid in state['submissions']: return None
                    return dict(kind='checkpoint',action='enqueue_fifo',epoch=state['epoch'],
                                token=token,submission_id=sid,entry_id=state['fifo']['next_id'],
                                session=SESSION_ID,snapshot=snap)
            self._prepare(build,_rotation_fault=_rotation_fault)
            self.pin,e=self.w.admit(self.pin,token,sid,snap,reviewed=True,_fault=_fault)
            return self.pin,e
        return self._run(reviewed,run)

    def ingest_manual(self,expected,token,signer,updates,*,reviewed=False,_fault=None):
        # Signed ingestion can consume only unreserved capacity. It is
        # never replayed across rotation after an ambiguous result.
        def run():
            if expected!=self.pin: raise LedgerError('exact current pin required')
            self.pin,offset=self.w.ingest_manual(self.pin,token,signer,updates,
                                               reviewed=True,_fault=_fault)
            return self.pin,offset
        return self._run(reviewed,run)

    def append(self,expected,command,*,reviewed=False,_fault=None):
        # No rotation here: evidence is signed against the exact prior pin.
        def run():
            if expected!=self.pin or type(command) is not dict:
                raise LedgerError('exact current lifecycle pin required')
            action=command.get('action')
            if (command.get('kind')!='checkpoint'
                    or action not in ('attempt','timing_edit','manual_copy','manual_confirmation',
                                      'manual_interruption','settle_fifo','quarantine_head','review_quarantine')
                    or (action in ('manual_copy','manual_confirmation') and command.get('phase')=='intent')):
                raise LedgerError('new lifecycle must use guarded entry point')
            if ((action=='attempt' and command.get('event_kind')=='intent')
                    or (action=='timing_edit' and command.get('phase')=='intent')):
                if 'signature' in command or 'at' in command:
                    raise LedgerError('unsigned new intent required')
                boundary(self,command.get('token'))
            self.pin=self.w.append(self.pin,command,_fault=_fault)
            return self.pin
        return self._run(reviewed,run)
