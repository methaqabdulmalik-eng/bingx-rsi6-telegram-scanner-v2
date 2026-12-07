"""F.7a synthetic supervised termination and recovery review gate.
No authority to transfer ownership or send. Same-host supervisor only.
A trusted registration must bind the actual runner to scope and epoch.
"""
from dataclasses import dataclass
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from delta_ledger import LedgerError, canonical, hex64, integer, MAX_EVENTS
from postgres_checkpoint import SnapshotPin
from independent_pin_witness import WitnessedRecovery
from strict_receipt_ledger import StrictReceiptLedger

def _pin(pin):
    if not isinstance(pin,SnapshotPin): raise LedgerError('exact witness pin required')
    return [pin.ledger.revision,pin.ledger.digest,pin.digest]

@dataclass(frozen=True)
class TerminationReceipt:
    body: bytes
    signature: bytes

class FixtureSupervisor:
    """Owns an actual Popen handle, not an arbitrary PID or caller assertion.
    Only a trusted synthetic supervisor may register a fixture child.
    Not evidence of termination of descendants or a remote runner.
    """
    def __init__(self,process,scope,epoch,key,*,synthetic_only=False):
        if (synthetic_only is not True or not isinstance(process,subprocess.Popen)
                or not isinstance(scope,str) or not integer(epoch,1,MAX_EVENTS)
                or not isinstance(key,Ed25519PrivateKey)):
            raise LedgerError('explicit trusted fixture registration required')
        self.process=process
        self.scope=scope
        self.epoch=epoch
        self.key=key
        self.runner_id=secrets.token_hex(32)
        self._issued=False

    def attest(self,pin):
        if self._issued: raise LedgerError('termination receipt already issued')
        encoded=_pin(pin)
        # Popen.poll reaps the actual registered child; a live process cannot attest.
        status=self.process.poll()
        if status is None: raise LedgerError('registered process still alive')
        body=canonical(dict(version=1,scope=self.scope,epoch=self.epoch,
                            runner_id=self.runner_id,pin=encoded,exit_status=status))
        receipt=TerminationReceipt(body,self.key.sign(body))
        self._issued=True
        return receipt

class RecoveryReviewGate:
    def __init__(self,coordinator,public_key,runner_id,epoch,*,synthetic_only=False):
        if (synthetic_only is not True or not isinstance(coordinator,WitnessedRecovery)
                or not isinstance(coordinator.ledger,StrictReceiptLedger)
                or not isinstance(public_key,Ed25519PublicKey) or not hex64(runner_id)
                or not integer(epoch,1,MAX_EVENTS)):
            raise LedgerError('explicit trusted review binding required')
        self.coordinator=coordinator
        self.public_key=public_key
        self.runner_id=runner_id
        self.epoch=epoch

    def _verify(self,receipt,pin):
        if (not isinstance(receipt,TerminationReceipt)
                or not isinstance(receipt.body,bytes) or len(receipt.body)>2048
                or not isinstance(receipt.signature,bytes) or len(receipt.signature)!=64):
            raise LedgerError('invalid termination receipt')
        try:
            self.public_key.verify(receipt.signature,receipt.body)
            b=json.loads(receipt.body)
            if (canonical(b)!=receipt.body
                    or set(b)!={'version','scope','epoch','runner_id','pin','exit_status'}
                    or type(b['version']) is not int or b['version']!=1
                    or b['scope']!=self.coordinator.ledger.scope
                    or type(b['epoch']) is not int or b['epoch']!=self.epoch
                    or b['runner_id']!=self.runner_id or b['pin']!=_pin(pin)
                    or type(b['exit_status']) is not int):
                raise LedgerError('termination evidence binding mismatch')
        except Exception as exc:
            raise LedgerError('termination receipt authentication failed') from exc
        return b

    def review(self,receipt,*,reviewed=False):
        """No mutation: review exact latest state, do not transfer ownership."""
        if reviewed is not True: raise LedgerError('explicit review required')
        pin=self.coordinator.witness.current()
        evidence=self._verify(receipt,pin)
        with tempfile.TemporaryDirectory() as d:
            state=self.coordinator.recover(Path(d),reviewed=True)
        if self.coordinator.witness.current()!=pin:
            raise LedgerError('witness changed during review')
        if state['epoch']!=self.epoch or not state['owner_present'] or not state['lease_expired']:
            raise LedgerError('exact expired owner required')
        if state['unexposed'] or state['uncertain']:
            raise LedgerError('unresolved operation; manual reconciliation required')
        return dict(eligible_for_reviewed_retirement=True,epoch=self.epoch,
                    pin=pin,exit_status=evidence['exit_status'],
                    acknowledged=tuple(state['acknowledged']),
                    ownership_transferred=False,authorized_to_send=False)
