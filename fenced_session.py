"""F.3.2 offline adapter for existing checkpoint/transport interfaces.

Explicit test/reference construction only. No CLI, live provider or main wiring.
Caller holds the existing workspace session lock for its entire lifetime.
Both checkpoint writers share a local mutex, never held during fake transport.
"""
import hashlib
from pathlib import Path
import threading
from disaster_recovery import VaultError
from fenced_vault import ReferenceTransport, _anchors, _payload
from session_state import NAMES
from state_store import SessionCheckpoint, canonical


class MirroredSession:
    def __init__(self, store, lease, root, *, stop_requested=lambda: False, request_stop=lambda: None):
        self.store, self.lease, self.root = store, lease, Path(root).resolve()
        self._lock = threading.RLock()
        self.failed = False
        self.stop_requested, self.request_stop = stop_requested, request_stop
        self._local = {name:SessionCheckpoint(self.root/name) for name in NAMES[::2]}
        self._anchors = _anchors(self.root)
        if self._anchors != store.checkpoint_anchors(lease,self.root):
            raise VaultError('Initial local/mirror anchors differ')
        self.alert = MirroredCheckpoint(self,NAMES[0])
        self.manual = MirroredCheckpoint(self,NAMES[2])

    def _fail(self):
        self.failed = True
        self.request_stop()

    def _check(self):
        if self.failed:
            raise VaultError('Mirrored session requires explicit recovery')
        for cp in self._local.values():
            _,_,repair = cp.verify()
            if repair:
                raise VaultError('Local checkpoint requires repair')
        if self._anchors != self.store.checkpoint_anchors(self.lease,self.root):
            raise VaultError('Independent checkpoint changed')

    def _verify(self,name):
        with self._lock:
            try:
                self._check()
                return self._local[name].verify()
            except Exception:
                self._fail()
                raise

    def _save(self,name,state):
        with self._lock:
            try:
                self._check()
                self._local[name].save(state)
                self.store.mirror_checkpoint(self.root,self.lease,self._anchors)
                self._anchors = _anchors(self.root)
            except Exception:
                # The local write or independent commit may already exist. No
                # retry, no more traffic, no acceptance on an ambiguous return.
                self._fail()
                raise

    def api(self, stream, transport):
        """Inject only into isolated scanner/manual tests; fail closed on errors.

        Stable ID binds stream, epoch, committed checkpoint and exact payload.
        An ambiguous request stops the session; no automatic retry classification.
        Read/poll are deliberately unsupported; no unguarded fallback.
        """
        if stream not in ('alert','manual'):
            raise VaultError('Invalid stream')
        name = NAMES[0] if stream=='alert' else NAMES[2]
        def guarded(method,payload=None,timeout=25):
            try:
                with self._lock:
                    self._check()
                    if self.stop_requested():
                        raise VaultError('Session stopping')
                    frozen = _payload(method,payload)
                    op = hashlib.sha256(canonical([stream,self.lease.epoch,self._anchors[name],method,frozen])).hexdigest()
                def before_transport(method,payload):
                    with self._lock:
                        self._check()
                        if self.stop_requested():
                            raise VaultError('Session stopping before transport')
                    return transport(method,payload)
                return ReferenceTransport(self.store,self.lease,before_transport).send(op,method,frozen)
            except Exception:
                with self._lock:
                    self._fail()
                raise
        return guarded


    def stable_api(self, stream, transport):
        """Strict reference path; legacy api remains for prior isolated fixtures.
        Uses actual persisted alert/manual intent; no read/poll or admin fallback.
        """
        if stream not in ('alert','manual'):
            raise VaultError('Invalid stream')
        def guarded(method,payload=None,timeout=25):
            try:
                with self._lock:
                    self._check()
                    if self.stop_requested():
                        raise VaultError('Session stopping')
                    frozen = _payload(method,payload)
                    operation = self.store.begin_logical(self.lease,stream,method,frozen,self.root,self._anchors)
                self.store.gate(self.lease,operation,method,frozen)
                self.store.verify_exposed(self.lease,operation,method,frozen)
                with self._lock:
                    self._check()
                    if self.stop_requested():
                        raise VaultError('Session stopping before transport')
                result=transport(method,frozen)
                self.store.acknowledge(self.lease,operation,result)
                return result
            except Exception:
                with self._lock:
                    self._fail()
                raise
        return guarded


class MirroredCheckpoint:
    def __init__(self,session,name):
        self.session,self.name = session,name
        self.path = session.root/name

    @property
    def failed(self):
        return self.session.failed

    def verify(self):
        return self.session._verify(self.name)

    def load(self):
        from state_store import validated
        return validated(self.verify()[1])

    def save(self,state):
        self.session._save(self.name,state)
