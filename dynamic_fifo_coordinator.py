"""Single-process shared exact-pin coordinator for synthetic admission/dispatch.

Serialize authenticated DB transitions, never hold coordinator lock across
the scripted transport. All workers must use this coordinator. Any write or
ambiguous storage failure stops the fixture; no automatic pin refresh.
"""
import threading
from delta_ledger import LedgerError
from dynamic_fifo_ledger import DynamicFifoLedger
from quarantine_fifo_ledger import QuarantineFifoLedger
from reviewed_quarantine_ledger import ReviewedQuarantineLedger
from timing_edit_ledger import TimingEditLedger
from manual_admission_ledger import ManualAdmissionLedger
from manual_copy_ledger import ManualCopyLedger
from manual_confirmation_ledger import ManualConfirmationLedger
from parallel_manual_ledger import ParallelManualLedger
from attempt_dispatch_fixture import SyntheticAttemptDispatch


class DynamicFifoCoordinator:
    def __init__(self,ledger,pin,token,*,reviewed=False,synthetic_only=False):
        if reviewed is not True or synthetic_only is not True or type(ledger) not in (DynamicFifoLedger, QuarantineFifoLedger, ReviewedQuarantineLedger, TimingEditLedger, ManualAdmissionLedger, ManualCopyLedger, ManualConfirmationLedger, ParallelManualLedger):
            raise LedgerError('explicit isolated coordinator required')
        self.ledger=ledger; self._pin=pin; self.token=token
        self.lock=threading.RLock()
        self.stopped=False; self.active=False
        ledger.fifo_view(pin)

    @property
    def pin(self):
        with self.lock:
            return self._pin

    def _guard(self):
        if self.stopped:
            raise LedgerError('coordinator requires explicit review')

    def admit(self,submission_id,snapshot,*,_fault=None):
        with self.lock:
            self._guard()
            try:
                self._pin,eid=self.ledger.admit(self._pin,self.token,submission_id,snapshot,
                                                reviewed=True,_fault=_fault)
                return eid
            except BaseException:
                self.stopped=True
                raise

    def advance(self):
        with self.lock:
            self._guard()
            if self.active: raise LedgerError('dispatch in progress')
            try:
                self._pin=self.ledger.advance(self._pin,self.token,reviewed=True)
                return self._pin
            except BaseException:
                self.stopped=True
                raise

    def settle(self):
        with self.lock:
            self._guard()
            if self.active: raise LedgerError('dispatch in progress')
            try:
                self._pin=self.ledger.settle(self._pin,self.token,reviewed=True)
                return self._pin
            except BaseException:
                self.stopped=True
                raise

    def quarantine(self,*,reviewed=False):
        with self.lock:
            self._guard()
            if reviewed is not True or type(self.ledger) not in (QuarantineFifoLedger, ReviewedQuarantineLedger, TimingEditLedger, ManualAdmissionLedger, ManualCopyLedger, ManualConfirmationLedger, ParallelManualLedger):
                raise LedgerError('explicit quarantine review required')
            if self.active: raise LedgerError('dispatch in progress')
            try:
                self._pin=self.ledger.quarantine(self._pin,self.token,reviewed=True)
                return self._pin
            except BaseException:
                self.stopped=True
                raise

    def review_quarantine(self,command,*,reviewed=False):
        with self.lock:
            self._guard()
            if reviewed is not True or type(self.ledger) not in (ReviewedQuarantineLedger, TimingEditLedger, ManualAdmissionLedger, ManualCopyLedger, ManualConfirmationLedger, ParallelManualLedger):
                raise LedgerError('explicit independent review required')
            if self.active: raise LedgerError('dispatch in progress')
            try:
                self._pin=self.ledger.review(self._pin,command,reviewed=True)
                return self._pin
            except BaseException:
                self.stopped=True
                raise

    def ingest_manual(self,signer,updates,*,reviewed=False,_fault=None):
        with self.lock:
            self._guard()
            if reviewed is not True or type(self.ledger) not in (ManualAdmissionLedger, ManualCopyLedger, ManualConfirmationLedger, ParallelManualLedger):
                raise LedgerError('explicit isolated receiver review required')
            if self.active and type(self.ledger) in (ManualCopyLedger, ManualConfirmationLedger, ParallelManualLedger):
                raise LedgerError('manual receiver deferred during dispatch')
            try:
                self._pin,offset=self.ledger.ingest_manual(self._pin,self.token,signer,updates,
                                                           reviewed=True,_fault=_fault)
                return offset
            except BaseException:
                self.stopped=True
                raise

    def dispatch(self,signer,transport):
        with self.lock:
            self._guard()
            if self.active: raise LedgerError('dispatch in progress')
            record=self.ledger.fifo_view(self._pin)['bound_head']
            if not record: raise LedgerError('no active head')
            return CoordinatedDispatch(self,signer,record['record'],transport)


class CoordinatedDispatch(SyntheticAttemptDispatch):
    def __init__(self,coordinator,signer,record,transport):
        self.coordinator=coordinator
        super().__init__(coordinator.ledger,coordinator.pin,signer,record,transport,
                         reviewed=True,synthetic_only=True)

    @property
    def pin(self):
        return self.coordinator.pin

    @pin.setter
    def pin(self,value):
        # Constructor and authenticated transition path run under shared lock.
        with self.coordinator.lock:
            self.coordinator._pin=value

    def _state(self):
        with self.coordinator.lock:
            self.coordinator._guard()
            return super()._state()

    def _bot_ready(self):
        with self.coordinator.lock:
            self.coordinator._guard()
            return super()._bot_ready()

    def _inspect(self):
        with self.coordinator.lock:
            self.coordinator._guard()
            return super()._inspect()

    def _event(self,*args,**kwargs):
        with self.coordinator.lock:
            self.coordinator._guard()
            try:
                return super()._event(*args,**kwargs)
            except BaseException:
                self.coordinator.stopped=True
                raise

    def _edit_event(self,*args,**kwargs):
        with self.coordinator.lock:
            self.coordinator._guard()
            try:
                return super()._edit_event(*args,**kwargs)
            except BaseException:
                self.coordinator.stopped=True
                raise

    def run(self):
        c=self.coordinator
        with c.lock:
            c._guard()
            if c.active: raise LedgerError('another dispatch in progress')
            c.active=True
        try:
            return super().run()
        except BaseException:
            with c.lock: c.stopped=True
            raise
        finally:
            with c.lock: c.active=False
