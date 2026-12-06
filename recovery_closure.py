"""F.3.8 conservative offline quarantine and confirmed-rejection retirement.
No automatic release or replay. Retain the original records and FIFO evidence.
"""
import copy
from disaster_recovery import VaultError
from recovery_policy import FreshnessError
from signal_outbox import KEY, MAX_ID, validate_snapshot, OutboxError

QUARANTINE = 'signal_quarantine'
MAX_QUARANTINED = 4096  # experimental bound; never evict evidence
REASONS = {'stale_delivery', 'stale_observation', 'retired_rejection'}


def pair(snapshot):
    return f"{snapshot['symbol']}|{snapshot['timeframe']}"


def validate_quarantine(state):
    q = state.get(QUARANTINE)
    if QUARANTINE not in state:
        return
    if ('manual' in state or not isinstance(q, dict) or set(q) != {'blocked', 'entries'}
            or not isinstance(q['blocked'], dict) or len(q['blocked']) > MAX_QUARANTINED
            or not isinstance(q['entries'], list) or len(q['entries']) > MAX_QUARANTINED):
        raise OutboxError('Invalid quarantine or capacity')
    for key, reason in q['blocked'].items():
        if (not isinstance(key, str) or not key.endswith('|1h') or not 4 <= len(key) <= 131
                or key[:-3].upper() == 'RATS-USDT' or not isinstance(reason,str) or reason not in REASONS):
            raise OutboxError('Invalid quarantined pair')
    queue = state.get(KEY)
    pending = {e['id'] for e in queue['items']} if queue is not None else set()
    previous = 0
    for entry in q['entries']:
        if (not isinstance(entry, dict) or set(entry) != {'id','session','snapshot'}
                or type(entry['id']) is not int or not previous < entry['id'] < MAX_ID
                or entry['id'] in pending or (queue is not None and entry['id'] >= queue['next_id'])
                or not isinstance(entry['session'], str) or not 1 <= len(entry['session']) <= 128):
            raise OutboxError('Invalid quarantined observation identity')
        validate_snapshot(entry['snapshot'])
        if pair(entry['snapshot']) not in q['blocked']:
            raise OutboxError('Quarantined observation lacks pair block')
        previous = entry['id']


def block_pair(state, key, reason):
    q = state.setdefault(QUARANTINE, {'blocked': {}, 'entries': []})
    q['blocked'].setdefault(key, reason)
    validate_quarantine(state)


def stale_records(state, policy):
    """Block stale unresolved records in place, preserving all receipts."""
    before = copy.deepcopy(state.get(QUARANTINE))
    for key, record in state.get('deliveries', {}).items():
        if any(e['status'] in ('pending','in_flight','uncertain') for e in record['destinations'].values()):
            try:
                policy.check(record['snapshot'],record['session'])
            except FreshnessError:
                block_pair(state,key,'stale_delivery')
    return before != state.get(QUARANTINE)


def quarantine_entry(state, entry, policy):
    """Called by sole dispatch writer; caller must atomically complete FIFO.
    Never delete or mutate a delivery record. All subsequent observations for
    a blocked pair are retained, not acted upon, until explicit future review.
    """
    key = pair(entry['snapshot'])
    stale_records(state,policy)
    if key not in state.get(QUARANTINE,{}).get('blocked',{}):
        try:
            policy.check(entry['snapshot'],entry['session'])
        except FreshnessError:
            block_pair(state,key,'stale_observation')
        else:
            return False
    state[QUARANTINE]['entries'].append(copy.deepcopy(entry))
    validate_quarantine(state)
    return True


def retire_rejections(scope, journal, epoch, checkpoints):
    """Only an all-rejected strict epoch; do not cancel uncertain effects.
    Permanently abandon these logical operations, never fabricate a receipt.
    """
    from operation_identity import operation_id, episode, alert_text
    rows = {k:v for k,v in journal.items() if v['epoch']==epoch}
    if not rows:
        raise VaultError('No rejected operations')
    for op,row in rows.items():
        ident=row.get('identity',{})
        if (not ident or operation_id(scope,ident)!=op or row['status']!='rejected'
                or row.get('retry_policy') is not True or row['receipts'] or not row.get('rejections')
                or row.get('settlement_conflict') or any(type(h.get('code')) is not int or not (h['code']==0 or 400<=h['code']<500) for h in row['rejections'])):
            raise VaultError('Epoch not entirely confirmed rejected')
        payload=row['payload']
        if ident['kind']=='alert' and row['method']=='sendMessage':
            state=checkpoints['alert_state.json']; record=state.get('deliveries',{}).get(ident['key'])
            if (not record or episode(record)!=ident['episode'] or alert_text(record)!=payload['text']
                    or str(payload['chat_id'])!=ident['destination']
                    or record['destinations'].get(ident['destination'],{}).get('status') not in ('pending','in_flight','uncertain')):
                raise VaultError('Rejected alert evidence does not match')
            block_pair(state,ident['key'],'retired_rejection')
        elif ident['kind']=='manual' and row['method'] in ('copyMessage','copyMessages'):
            m=checkpoints['manual_state.json']['manual']
            ids=[payload['message_id']] if row['method']=='copyMessage' else payload['message_ids']
            if (ids!=ident['ids'] or str(m['owner'])!=ident['source'] or m['channel']!=ident['destination']
                    or str(payload['from_chat_id'])!=ident['source'] or str(payload['chat_id'])!=ident['destination']):
                raise VaultError('Rejected manual evidence does not match')
            for mid in ids:
                record=m['records'].get(str(mid),{})
                if record.get('status') not in ('pending','in_flight','uncertain','failed') or 'destination_id' in record or record.get('partial_receipts'):
                    raise VaultError('Rejected manual record conflicts')
                record['status']='failed'
        else:
            raise VaultError('Unsupported rejection retirement')
        row['status']='retired_rejection'
