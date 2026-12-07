"""F.7c.1b.1 bounded synthetic alert dispatch; no live transport or FIFO removal.
Actual scanner.send_telegram_alert callbacks, single trusted workspace writer.
All ambiguous failures stop; no automatic retry, manual publishing or polling.
"""
import copy
from datetime import datetime
import hashlib
import hmac
import json
import threading
from delta_ledger import LedgerError,canonical
from postgres_checkpoint import PostgresCheckpoint,SnapshotPin
from admission_checkpoint import AdmissionLedger,AdmissionCheckpoint
from retirement_ledger import RetirementLedger
from strict_receipt_ledger import StrictReceiptLedger
from delivery_state import new_record,restore_fields,SESSION_ID
from operation_identity import episode,operation_id,alert_text
from signal_outbox import KEY,validate_outbox
from recovery_policy import FreshnessPolicy
from session_state import NAMES
from fenced_vault import _payload,_receipts

def _head(state,manual):
    q=state.get(KEY); validate_outbox(q)
    if not q['items']: raise LedgerError('exact FIFO head required')
    entry=q['items'][0]; s=entry['snapshot']
    direction='long' if s['rsi']<=5 else 'short' if s['rsi']>=98 else None
    if direction is None: raise LedgerError('neutral observation not supported by alert fixture')
    key=s['symbol']+'|'+s['timeframe']
    if key in state.get('zones',{}) or state.get('signal_quarantine'):
        raise LedgerError('existing zone or quarantine requires separate integration')
    m=manual['manual']; destinations=list(dict.fromkeys([str(m['owner']),m['channel']]))
    if len(destinations)!=2: raise LedgerError('two configured destinations required')
    f=dict(symbol=s['symbol'],timeframe=s['timeframe'],direction=direction.upper(),
           signal_label='LONG <= 🟢' if direction=='long' else 'SHORT >= 🔴',
           price=s['signal_price'],rsi=s['rsi'],detected_at=datetime.fromisoformat(s['detected_at']),
           detected_monotonic=s['detected_monotonic'],volume_text=s['volume_text'],
           candle_time=s['candle_time'],candle_status=s['candle_status'])
    original=new_record(direction,f,destinations); original['session']=entry['session']
    r=state.get('deliveries',{}).get(key)
    if r is not None:
        if episode(r)!=episode(original) or set(r['destinations'])!=set(destinations):
            raise LedgerError('record differs from exact FIFO head')
    return entry,key,copy.deepcopy(r if r is not None else original),destinations

def _alert_identity(key,record,dest):
    return dict(kind='alert',episode=episode(record),key=key,destination=dest)

class AlertDispatchLedger(AdmissionLedger):
    def __init__(self,connect,scope,key,supervisor_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,supervisor_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.1 alert dispatch',hashlib.sha256).digest()
        self.checkpoint=PostgresCheckpoint(self,synthetic_only=True)
        self.binding_key=hmac.new(self.key,b'operation binding',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['F.7c.1b.1 genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['F.7c.1b.1 alert dispatch',self.scope,rev,previous])

    def _dispatch_head(self,state,manual):
        return _head(state,manual)

    def _begin_alert_state(self,state,key,record):
        pass

    def _apply_event(self,state,event,previous):
        if event.get('kind') in ('intent','expose','ack'):
            return RetirementLedger._apply_event(self,state,event,previous)
        return super()._apply_event(state,event,previous)

    def append_checkpoint(self,root,expected,command,*,_fault=None,_prepare=None):
        if not isinstance(expected,SnapshotPin) or not isinstance(command,dict):
            raise LedgerError('exact command and pin required')
        cmd=json.loads(canonical(command)); kind=cmd.get('kind')
        if kind not in ('intent','expose','ack'):
            return super().append_checkpoint(root,expected,cmd,_fault=_fault,_prepare=_prepare)
        def validate(cur,old,new):
            before=self._read_pair(cur,expected); after=self._read_pair(cur,new)
            if old!=expected.ledger or canonical(before[NAMES[2]])!=canonical(after[NAMES[2]]):
                raise LedgerError('manual state or old pin changed')
            bg,state=before[NAMES[0]]; ag,actual=after[NAMES[0]]
            entry,key,record,destinations=self._dispatch_head(state,before[NAMES[2]][1])
            change=False
            if kind=='intent':
                if cmd.get('stream')!='alert': raise LedgerError('alert-only fixture')
                p=cmd['payload']; dest=str(p['chat_id'])
                if dest not in destinations: raise LedgerError('destination not configured')
                ident=_alert_identity(key,record,dest)
                if cmd['method']=='sendMessage':
                    if (cmd['identity']!=ident or record['destinations'][dest]['status']!='pending'
                            or p!=dict(chat_id=dest,text=alert_text(record),parse_mode='HTML')):
                        raise LedgerError('exact pending alert required')
                    self._begin_alert_state(state,key,record)
                    record['destinations'][dest]={'status':'in_flight'}
                    change=True
                elif cmd['method']=='editMessageText':
                    if (any(record['destinations'][d]['status']!='acknowledged' for d in destinations)
                            or cmd['identity']!=dict(kind='edit',parent=operation_id(self.scope,ident),destination=dest)
                            or p['message_id']!=record['destinations'][dest]['message_id']):
                        raise LedgerError('both sends must precede exact parent edit')
                else: raise LedgerError('unsupported alert method')
            elif kind=='ack':
                matches=[d for d in destinations if operation_id(self.scope,_alert_identity(key,record,d))==cmd['op']]
                if matches:
                    dest=matches[0]
                    if record['destinations'][dest]['status']!='in_flight' or len(cmd['receipts'])!=1:
                        raise LedgerError('exact in-flight receipt required')
                    record['destinations'][dest]=dict(status='acknowledged',message_id=cmd['receipts'][0])
                    change=True
                # Strict base validates edit method, parent and response.
            if change: state.setdefault('deliveries',{})[key]=record
            if ag!=bg+int(change) or canonical(state)!=canonical(actual):
                raise LedgerError('dispatch may change only exact destination state; FIFO retained')
        return StrictReceiptLedger.append_checkpoint(self,root,expected,cmd,_fault=_fault,_prepare=_prepare,_validate=validate)

class _FixtureTransportUnknown(RuntimeError):
    """Only raised for a timeout from the injected transport itself."""

class SyntheticAlertDispatch:
    """Actual sender function with fake transport. Never claims live authorization."""
    def __init__(self,checkpoint,scanner,transport,*,policy=None,synthetic_only=False):
        if (synthetic_only is not True or not isinstance(checkpoint,AdmissionCheckpoint)
                or not isinstance(checkpoint.ledger,AlertDispatchLedger) or not callable(transport)
                or getattr(scanner,'__name__',None)!='scanner'):
            raise LedgerError('explicit synthetic alert fixture required')
        self.cp=checkpoint; self.scanner=scanner; self.transport=transport
        self.policy=FreshnessPolicy() if policy is None else policy
        if not isinstance(self.policy,FreshnessPolicy): raise LedgerError('freshness policy required')
        self._run_lock=threading.Lock()

    def _commit(self,kind,state=None,**kw):
        cp=self.cp
        with cp._lock:
            cp._guard()
            if state is not None: cp.local.save(state)
            cp.pin=cp.coordinator.append(cp.root,dict(kind=kind,epoch=cp.epoch,token=cp.token,**kw))
            cp._guard()

    def _independent_timeout(self):
        return False

    def dispatch_head(self):
        if not self._run_lock.acquire(blocking=False): raise LedgerError('dispatch already running')
        cp=self.cp
        try:
            state=cp.verify()[1]
            from state_store import latest
            manual=latest(cp.root/NAMES[2])[1]
            entry,key,record,dests=cp.ledger._dispatch_head(state,manual)
            self.policy.check(entry['snapshot'],entry['session'])
            if entry['session']!=SESSION_ID or any(record['destinations'][d]['status']!='pending' for d in dests):
                raise LedgerError('only fresh wholly pending head supported; no replay')
            if [str(self.scanner.TELEGRAM_CHAT_ID),str(self.scanner.TELEGRAM_CHANNEL_ID)]!=dests:
                raise LedgerError('scanner destination configuration mismatch')
            pending={}
            unknown_sends={}
            def on_delivery(dest,status,*,message_id=None,retry_after=0):
                if status=='in_flight':
                    self.policy.check(entry['snapshot'],entry['session'])
                    raw=cp.verify()[1]; _,_,r,_=cp.ledger._dispatch_head(raw,manual)
                    ident=_alert_identity(key,r,dest)
                    p=dict(chat_id=dest,text=alert_text(r),parse_mode='HTML')
                    cp.ledger._begin_alert_state(raw,key,r)
                    r['destinations'][dest]={'status':'in_flight'}
                    raw.setdefault('deliveries',{})[key]=r
                    self._commit('intent',raw,stream='alert',method='sendMessage',payload=p,identity=ident)
                    pending[dest]=(operation_id(cp.ledger.scope,ident),p)
                elif status=='acknowledged':
                    raw=cp.verify()[1]
                    if raw['deliveries'][key]['destinations'][dest]!=dict(status='acknowledged',message_id=message_id):
                        raise LedgerError('sender callback disagrees with durable ACK')
                elif status=='uncertain' and self._independent_timeout() and dest in unknown_sends:
                    raw=cp.verify()[1]
                    op=unknown_sends[dest]
                    evidence=cp.ledger.inspect(cp.pin.ledger)
                    if (raw['deliveries'][key]['destinations'][dest]['status']!='in_flight'
                            or evidence['operations'].get(op,{}).get('status')!='exposed'):
                        raise LedgerError('uncertain send evidence not confirmed')
                else:
                    raise LedgerError('non-success requires explicit recovery')
            def _api(method,payload=None,timeout=25):
                p=_payload(method,payload); dest=str(p['chat_id'])
                self.policy.check(entry['snapshot'],entry['session'])
                if method=='sendMessage':
                    op,frozen=pending.pop(dest)
                    if p!=frozen: raise LedgerError('send payload changed')
                elif method=='editMessageText':
                    raw=cp.verify()[1]; _,_,r,_=cp.ledger._dispatch_head(raw,manual)
                    if self._independent_timeout() and unknown_sends:
                        # No edit intent or effect: preserve initial receipts, partial
                        # head remains blocked for review after the independent send.
                        raise _FixtureTransportUnknown('optional edit deferred on partial send')
                    ident=dict(kind='edit',parent=operation_id(cp.ledger.scope,_alert_identity(key,r,dest)),destination=dest)
                    self._commit('intent',stream='alert',method=method,payload=p,identity=ident)
                    op=operation_id(cp.ledger.scope,ident)
                else: raise LedgerError('unsupported method')
                self._commit('expose',op=op)
                self.policy.check(entry['snapshot'],entry['session'])
                cp.verify()
                try:
                    result=self.transport(method,copy.deepcopy(p))
                except TimeoutError as exc:
                    if not self._independent_timeout(): raise
                    # Only a transport timeout is isolatable. Any storage, clock
                    # or witness error here propagates through the fatal guard.
                    cp.verify()
                    evidence=cp.ledger.inspect(cp.pin.ledger)
                    if evidence['operations'].get(op,{}).get('status')!='exposed':
                        raise LedgerError('timeout without durable exposure') from exc
                    if method=='sendMessage': unknown_sends[dest]=op
                    raise _FixtureTransportUnknown('synthetic transport outcome unknown') from exc
                response=json.loads(canonical(result))
                receipts=_receipts(method,p,response)
                raw=None
                if method=='sendMessage':
                    raw=cp.verify()[1]
                    raw['deliveries'][key]['destinations'][dest]=dict(status='acknowledged',message_id=receipts[0])
                self._commit('ack',raw,op=op,receipts=receipts,response=response)
                return response
            def api(method,payload=None,timeout=25):
                try:
                    return _api(method,payload,timeout)
                except _FixtureTransportUnknown:
                    if not self._independent_timeout(): cp._fail()
                    raise
                except Exception:
                    cp._fail()
                    raise
            # Use the real scanner's ordering and formatter; no locks held across fake I/O.
            fields=restore_fields(record)
            self.scanner.send_telegram_alert(**fields,destinations=dests,on_delivery=on_delivery,api=api)
            raw=cp.verify()[1]
            if pending or any(raw['deliveries'][key]['destinations'][d]['status']!='acknowledged' for d in dests):
                raise LedgerError('incomplete initial sends')
            # send_telegram_alert catches edit failures. Do not declare success
            # unless both exact edit acknowledgements are present too.
            state=cp.ledger.inspect(cp.pin.ledger)
            for d in dests:
                parent=operation_id(cp.ledger.scope,_alert_identity(key,record,d))
                edit=operation_id(cp.ledger.scope,dict(kind='edit',parent=parent,destination=d))
                status=state['operations'].get(edit,{}).get('status')
                if status!='ack' and not (self._independent_timeout() and status=='exposed'):
                    raise LedgerError('incomplete edit evidence')
            return dict(entry_id=entry['id'],receipts={d:raw['deliveries'][key]['destinations'][d]['message_id'] for d in dests},fifo_retained=True)
        except Exception:
            cp._fail()
            raise
        finally: self._run_lock.release()
