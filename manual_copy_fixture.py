"""No-network manual copy fixture, coordinated with alert writes."""
import copy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from delta_ledger import LedgerError
from manual_copy_ledger import ManualCopyLedger
from manual_confirmation_ledger import ManualConfirmationLedger
from attempt_postgres_ledger import evidence_body

class ManualScript:
    def __init__(self,outcomes):
        self.outcomes=copy.deepcopy(outcomes); self.calls=[]
    def take(self,method,payload):
        self.calls.append((method,copy.deepcopy(payload)))
        if not self.outcomes: raise LedgerError('missing fixture outcome')
        return self.outcomes.pop(0)

def run_manual_copy(c,signer,script,*,reviewed=False):
    if (reviewed is not True or type(c.ledger) not in (ManualCopyLedger, ManualConfirmationLedger)
            or type(script) is not ManualScript or not isinstance(signer,Ed25519PrivateKey)
            or signer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=
               c.ledger.public_key.public_bytes(Encoding.Raw,PublicFormat.Raw)):
        raise LedgerError('explicit synthetic copy required')
    with c.lock:
        c._guard()
        if c.active: raise LedgerError('dispatch already active')
        item=c.ledger.next_copy(c.pin,c.token)
        if item is None: return False
        c.active=True
    try:
        intent,method,payload=item
        common={k:intent[k] for k in ('kind','action','epoch','token','op')}
        with c.lock:
            c._guard()
            c._pin=c.ledger.append(c.pin,intent)
            c._pin=c.ledger.append(c.pin,dict(common,phase='expose'))
        outcome=script.take(method,payload)
        with c.lock:
            c._guard()
            cmd=dict(common,phase=outcome['kind'],outcome=outcome)
            cmd['signature']=signer.sign(evidence_body(c.ledger.scope,c.pin,cmd)).hex()
            c._pin=c.ledger.append(c.pin,cmd)
        return True
    except BaseException:
        with c.lock: c.stopped=True
        raise
    finally:
        with c.lock: c.active=False
