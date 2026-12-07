"""Scripted confirmation transport only; no actual Telegram access."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from delta_ledger import LedgerError
from manual_confirmation_ledger import ManualConfirmationLedger
from parallel_manual_ledger import ParallelManualLedger
from manual_copy_fixture import ManualScript
from attempt_postgres_ledger import evidence_body

def run_confirmation(c,signer,script,*,reviewed=False):
    from parallel_manual_coordinator import ParallelCoordinator
    parallel=type(c.ledger) is ParallelManualLedger
    if (reviewed is not True or type(c.ledger) not in (ManualConfirmationLedger, ParallelManualLedger)
            or (parallel and type(c) is not ParallelCoordinator)
            or type(script) is not ManualScript or not isinstance(signer,Ed25519PrivateKey)
            or signer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=
               c.ledger.public_key.public_bytes(Encoding.Raw,PublicFormat.Raw)):
        raise LedgerError('explicit synthetic confirmation required')
    with c.lock:
        c._guard()
        if c.active or (parallel and c.manual_running): raise LedgerError('dispatch already active')
        cmd=c.ledger.next_confirmation(c.pin,c.token)
        if cmd is None: return False
        c.active=True
    try:
        common={k:cmd[k] for k in ('kind','action','epoch','token','op')}
        with c.lock:
            c._guard()
            c._pin=c.ledger.append(c.pin,cmd)
            c._pin=c.ledger.append(c.pin,dict(common,phase='expose'))
        outcome=script.take('sendMessage',cmd['payload'])
        with c.lock:
            c._guard()
            event=dict(common,phase=outcome['kind'],outcome=outcome)
            event['signature']=signer.sign(evidence_body(c.ledger.scope,c.pin,event)).hex()
            c._pin=c.ledger.append(c.pin,event)
        return True
    except BaseException:
        with c.lock: c.stopped=True
        raise
    finally:
        with c.lock: c.active=False
