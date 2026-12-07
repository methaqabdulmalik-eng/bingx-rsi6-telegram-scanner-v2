"""F.7c.1b.3 candidate: optional-operation outcome classification.

Pure validator for a future authenticated event. This module does not alter
ledger state, authorize transport, release ownership, or consume FIFO entries.
The journal MUST come from authenticated replay; caller-supplied rows are not
proof of a Telegram outcome. No ACK is manufactured for failed/unknown edits
or confirmations.
"""
from delta_ledger import LedgerError, canonical, sha
from operation_identity import operation_id


def _require(condition, message):
    if not condition:
        raise LedgerError(message)


def _positive_id(value):
    return type(value) is int and value > 0


def optional_outcome(scope, journal, op):
    """Bind an optional operation to its acknowledged original operation.

    An unexposed intent is not attempted; an exposed request without ACK has
    unknown outcome. Neither classification permits resending the parent.
    A new ledger event must independently authenticate and persist this result
    at the exact pinned revision before any change to settlement rules.
    """
    try:
        row = journal[op]
        ident = row['identity']
        kind = ident['kind']
        _require(kind in ('edit', 'confirmation'), 'optional operation required')
        _require(set(ident) == {'kind', 'parent', 'destination'},
                 'exact optional identity required')
        _require(operation_id(scope, ident) == op, 'optional identity mismatch')
        parent_id = ident['parent']
        parent = journal[parent_id]
        pi = parent['identity']
        _require(operation_id(scope, pi) == parent_id, 'parent identity mismatch')
        _require(parent['status'] in ('ack', 'acknowledged'), 'parent not acknowledged')
        ids = parent['receipts']
        _require(isinstance(ids, list) and bool(ids)
                 and all(_positive_id(i) for i in ids)
                 and len(set(ids)) == len(ids), 'invalid parent receipts')
        payload = row['payload']
        pp = parent['payload']
        dest = ident['destination']
        _require(isinstance(dest, str) and str(payload['chat_id']) == dest,
                 'optional destination mismatch')
        if kind == 'edit':
            _require(row['stream'] == parent['stream'] == 'alert'
                     and row['method'] == 'editMessageText'
                     and parent['method'] == 'sendMessage' and pi['kind'] == 'alert'
                     and pi['destination'] == dest == str(pp['chat_id'])
                     and len(ids) == 1 and type(payload['message_id']) is int
                     and payload['message_id'] == ids[0]
                     and payload.get('parse_mode') == 'HTML',
                     'edit does not match exact acknowledged parent')
        else:
            source = pi['source']
            mids = pi['ids']
            _require(row['stream'] == parent['stream'] == 'manual'
                     and row['method'] == 'sendMessage' and pi['kind'] == 'manual'
                     and parent['method'] in ('copyMessage', 'copyMessages')
                     and isinstance(mids, list) and len(mids) == len(ids)
                     and all(_positive_id(i) for i in mids)
                     and mids == sorted(set(mids))
                     and source == dest == str(pp['from_chat_id'])
                     and pi['destination'] == str(pp['chat_id'])
                     and (mids == [pp['message_id']] if parent['method'] == 'copyMessage'
                          else mids == pp['message_ids'])
                     and set(payload) == {'chat_id', 'text'}
                     and payload['text'] == '✅ Published to VIP. Source message ID(s): '
                     + ', '.join(map(str, mids)), 'confirmation does not match exact parent')
        status = row['status']
        if status in ('ack', 'acknowledged'):
            receipts = row['receipts']
            _require(isinstance(receipts, list) and len(receipts) == 1
                     and _positive_id(receipts[0]), 'invalid optional ACK')
            if kind == 'edit':
                _require(receipts == ids, 'edit ACK differs from original message')
            outcome = 'acknowledged'
        else:
            _require(status in ('intent', 'exposed') and 'receipts' not in row,
                     'unknown or inconsistent optional status')
            outcome = 'not_exposed' if status == 'intent' else 'uncertain'
        # Hash the exact authenticated inputs for a prospective event binding.
        # This is not a signature or an authorization to consume a queue item.
        return dict(version=1, operation=op, parent=parent_id, kind=kind,
                    outcome=outcome, evidence_digest=sha(canonical([scope, row, parent])),
                    original_receipts=list(ids))
    except LedgerError:
        raise
    except (KeyError, TypeError, ValueError, OverflowError, AttributeError) as exc:
        raise LedgerError('invalid optional operation evidence') from exc
