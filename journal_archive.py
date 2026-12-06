"""F.4.2 non-destructive, authenticated terminal-journal export.

Offline evidence only, NOT a compaction/import or independent anti-rollback
service. The trusted exporter must verify quiescence and the exact head pin.
The archive retains message payloads encrypted; do not publish real archives.
"""
import hashlib
import hmac
import json
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from disaster_recovery import Receipt, VaultError
from state_store import canonical
from operation_identity import operation_id

MAX_ARCHIVE = 64 * 1024 * 1024


def _binding(scope, vault_key, pin):
    if not isinstance(pin, Receipt) or not isinstance(vault_key, bytes) or len(vault_key) != 32:
        raise VaultError('Archive requires exact head pin and vault key')
    key = hmac.new(vault_key, b'F.4.2 terminal journal archive', hashlib.sha256).digest()
    aad = canonical(['F.4.2 terminal archive v1',scope,pin.revision,pin.sha256])
    return key,aad


def _validate(scope, journal):
    from fenced_vault import _payload, _receipts
    if not isinstance(journal,dict):
        raise VaultError('Invalid archive journal')
    for op,row in journal.items():
        if (not isinstance(row,dict) or not isinstance(row.get('identity'),dict)
                or operation_id(scope,row['identity']) != op
                or row.get('status') not in ('acknowledged','retired_rejection')
                or row.get('settlement_conflict')):
            raise VaultError('Unsettled, legacy or conflicting archive evidence')
        payload=_payload(row['method'],row['payload'])
        ids=row['receipts']
        if row['status']=='acknowledged':
            if not isinstance(ids,list) or not ids:
                raise VaultError('Missing archived receipt')
            # Validate the shape of existing IDs; never infer delivery from it.
            existing=[{'message_id':i} for i in ids]
            checked=_receipts(row['method'],payload,existing if row['method']=='copyMessages' else existing[0])
            if checked!=ids:
                raise VaultError('Archived receipt mismatch')
        elif ids!=[] or not row.get('rejections'):
            raise VaultError('Invalid retired-rejection archive evidence')
    return journal


def seal_terminal_journal(scope, vault_key, pin, journal):
    key,aad=_binding(scope,vault_key,pin)
    data=canonical(_validate(scope,journal))
    if len(data)>MAX_ARCHIVE:
        raise VaultError('Archive capacity exceeded')
    nonce=secrets.token_bytes(12)
    return nonce+AESGCM(key).encrypt(nonce,data,aad)


def open_terminal_journal(scope, vault_key, pin, blob):
    key,aad=_binding(scope,vault_key,pin)
    if not isinstance(blob,bytes) or not 28<=len(blob)<=MAX_ARCHIVE+28:
        raise VaultError('Invalid archive size')
    try:
        data=AESGCM(key).decrypt(blob[:12],blob[12:],aad)
        journal=json.loads(data)
    except (InvalidTag,ValueError,UnicodeError) as exc:
        raise VaultError('Archive authentication or decoding failed') from exc
    return _validate(scope,journal)
