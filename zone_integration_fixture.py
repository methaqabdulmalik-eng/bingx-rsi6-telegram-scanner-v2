"""F.7c.1b.3c.2a exact signal-zone transitions, synthetic only.
No live network, no guessing unresolved results, no automatic retry.
Fresh no-effect observations are committed as authenticated FIFO completions.
"""
import copy
import hashlib
import hmac
from datetime import datetime,timezone
from delta_ledger import LedgerError,canonical
from postgres_checkpoint import PostgresCheckpoint
from receiver_integration_fixture import ReceiverIntegrationLedger
from independent_delivery_fixture import IndependentSyntheticDispatch
from settlement_ledger import complete_head
from alert_dispatch_fixture import _head
from admission_checkpoint import AdmissionCheckpoint
from signal_outbox import KEY,validate_outbox
from recovery_policy import FreshnessPolicy,age_seconds,CANDIDATE_MAX_AGE
from delivery_state import SESSION_ID
import time

def _classify(state):
    q=state.get(KEY); validate_outbox(q)
    if not q['items'] or state.get('signal_quarantine'):
        raise LedgerError('exact unquarantined FIFO head required')
    entry=q['items'][0]; s=entry['snapshot']; key=s['symbol']+'|'+s['timeframe']
    direction='long' if s['rsi']<=5 else 'short' if s['rsi']>=98 else None
    zone=state['zones'].get(key)
    if key in state.get('deliveries',{}):
        # Any incomplete delivery must remain attached to the same head.
        # No neutral or reversal may silently retire it.
        return entry,key,direction,'delivery'
    if direction is None: return entry,key,direction,'rearmed' if zone else 'neutral'
    if zone==direction: return entry,key,direction,'duplicate_suppressed'
    return entry,key,direction,'reversal' if zone else 'new'

class ZoneIntegrationLedger(ReceiverIntegrationLedger):
    def __init__(self,connect,scope,key,supervisor_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,supervisor_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3c.2a zone transitions',hashlib.sha256).digest()
        self.checkpoint=PostgresCheckpoint(self,synthetic_only=True)
        self.binding_key=hmac.new(self.key,b'operation binding',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F.7c.1b.3c.2a genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['F.7c.1b.3c.2a zone transitions',self.scope,rev,previous])

    def _dispatch_head(self,state,manual):
        _,key,direction,kind=_classify(state)
        if kind=='reversal':
            # A private copy is only used to derive the new record. Actual zone
            # removal occurs atomically with first intent, not in this read.
            state=copy.deepcopy(state)
            state['zones'].pop(key)
        return _head(state,manual)

    def _begin_alert_state(self,state,key,record):
        zone=state['zones'].get(key)
        if zone is not None:
            if zone==record['direction'] or key in state.get('deliveries',{}):
                raise LedgerError('duplicate zone or existing delivery')
            state['zones'].pop(key)

    def _completion_operations_valid(self,state,ops):
        return not ops or super()._completion_operations_valid(state,ops)

    def _plan(self,state,manual,journal):
        entry,key,direction,kind=_classify(state)
        if kind in ('neutral','rearmed','duplicate_suppressed'):
            # Never drop an observation around an unrelated unresolved active
            # delivery. This fixture has a single FIFO dispatch writer.
            if state.get('deliveries'): raise LedgerError('active delivery evidence requires review')
            result=copy.deepcopy(state)
            result[KEY]['items'].pop(0)
            if direction is None: result['zones'].pop(key,None)
            return entry['id'],[],result
        return super()._plan(state,manual,journal)

    def _validate_completion(self,cur,before,ops):
        if not ops:
            entry,_,_,_=_classify(before)
            # Check provider wall clock plus same-session monotonic age. Never
            # apply stale/recovered no-effect observations automatically.
            now=datetime.fromtimestamp(self._now(cur)/1000,timezone.utc)
            if age_seconds(entry['snapshot'],entry['session'],now=now,monotonic=time.monotonic())>CANDIDATE_MAX_AGE:
                raise LedgerError('stale observation requires review')

def process_head(checkpoint,scanner,transport,*,policy=None,synthetic_only=False):
    """Bounded exact FIFO step; uses actual sender and original zone thresholds."""
    cp=checkpoint
    if (synthetic_only is not True or not isinstance(cp,AdmissionCheckpoint)
            or not isinstance(cp.ledger,ZoneIntegrationLedger)
            or getattr(scanner,'__name__',None)!='scanner'):
        raise LedgerError('explicit synthetic zone runtime required')
    p=FreshnessPolicy() if policy is None else policy
    if not isinstance(p,FreshnessPolicy): raise LedgerError('freshness policy required')
    try:
        entry,key,direction,kind=_classify(cp.verify()[1])
        p.check(entry['snapshot'],entry['session'])
        actual,_=scanner.get_signal(entry['snapshot']['timeframe'],entry['snapshot']['rsi'])
        if actual!=direction: raise LedgerError('scanner zone policy differs')
        if kind in ('neutral','rearmed','duplicate_suppressed'):
            eid=complete_head(cp,reviewed=True,synthetic_only=True)
            return dict(entry_id=eid,outcome=kind,receipts={})
        r=IndependentSyntheticDispatch(cp,scanner,transport,policy=p,synthetic_only=True).dispatch_head()
        eid=complete_head(cp,reviewed=True,synthetic_only=True)
        if eid!=r['entry_id']: raise LedgerError('completion head mismatch')
        return dict(entry_id=eid,outcome='sent',receipts=r['receipts'])
    except Exception:
        cp._fail(); raise
