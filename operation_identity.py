"""F.3.4 strict offline logical operation identity and reconciliation helpers.
Never infer delivery from text alone or invent missing receipts.
"""
import hashlib
from delivery_state import restore_fields
from disaster_recovery import VaultError
from message_formatter import build_message
from state_store import canonical


def _hash(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def episode(record):
    # Persisted original record, independent of checkpoint generation and lease.
    return _hash(['alert-episode-v1',record['session'],record['direction'],record['snapshot']])


def operation_id(scope, identity):
    return _hash(['F.3.4-logical-v1',scope,identity])


def alert_text(record):
    f=restore_fields(record)
    return build_message(**{k:f[k] for k in ('symbol','timeframe','direction','rsi','price','detected_at','volume_text','candle_time','candle_status')})


def _manual_ids(method,payload):
    return [payload['message_id']] if method=='copyMessage' else payload['message_ids']


def resolve(stream, method, payload, checkpoints, journal):
    """Bind actual persisted intent, not changing revision or rendered timing."""
    chat=str(payload['chat_id'])
    if stream=='alert' and method=='sendMessage':
        matches=[]
        for key,record in checkpoints['alert_state.json'].get('deliveries',{}).items():
            entry=record['destinations'].get(chat,{})
            if entry.get('status')=='in_flight' and payload['text']==alert_text(record) and payload.get('parse_mode')=='HTML':
                matches.append(dict(kind='alert',episode=episode(record),key=key,destination=chat))
        if len(matches)==1: return matches[0]
    if stream=='alert' and method=='editMessageText':
        parents=[op for op,row in journal.items() if row.get('identity',{}).get('kind')=='alert' and row['status']=='acknowledged' and str(row['payload']['chat_id'])==chat and row['receipts']==[payload['message_id']]]
        if len(parents)==1 and payload.get('parse_mode')=='HTML':
            return dict(kind='edit',parent=parents[0],destination=chat)
    if stream=='manual':
        m=checkpoints['manual_state.json']['manual']; records=m['records']
        if method in ('copyMessage','copyMessages'):
            ids=_manual_ids(method,payload)
            if (str(m['owner'])==str(payload['from_chat_id']) and m['channel']==chat and ids==sorted(ids) and all(records.get(str(i),{}).get('status')=='in_flight' for i in ids)):
                if len(ids)>1 and (not records[str(ids[0])]['album'] or any(records[str(i)]['album']!=records[str(ids[0])]['album'] for i in ids)):
                    raise VaultError('Manual batch does not share a durable album')
                return dict(kind='manual',source=str(m['owner']),destination=chat,ids=ids)
        if method=='sendMessage' and chat==str(m['owner']) and set(payload)=={'chat_id','text'}:
            parents=[]
            for op,row in journal.items():
                ident=row.get('identity',{})
                if ident.get('kind')!='manual' or row['status']!='acknowledged' or ident['source']!=chat: continue
                ids=ident['ids']; text='✅ Published to VIP. Source message ID(s): '+', '.join(map(str,ids))
                if payload['text']==text and all(records.get(str(i),{}).get('status')=='acknowledged' and records[str(i)].get('destination_id')==receipt for i,receipt in zip(ids,row['receipts'])):
                    parents.append(op)
            if len(parents)==1: return dict(kind='confirmation',parent=parents[0],destination=chat)
    raise VaultError('No unique durable logical operation intent')


def reject_overlap(identity, journal):
    if identity['kind']!='manual': return
    for row in journal.values():
        other=row.get('identity',{})
        if other.get('kind')=='manual' and other['source']==identity['source'] and other['destination']==identity['destination'] and set(other['ids'])&set(identity['ids']):
            raise VaultError('Manual source already journaled, including overlapping batch')
        if not other and row['method'] in ('copyMessage','copyMessages') and str(row['payload']['from_chat_id'])==identity['source'] and str(row['payload']['chat_id'])==identity['destination'] and set(_manual_ids(row['method'],row['payload']))&set(identity['ids']):
            raise VaultError('Legacy manual source requires reconciliation')


def mark_settled(journal, checkpoints, anchors):
    """Record a historical exact receipt match in the same mirrored commit.
    Only a real checkpoint acknowledgement can justify later episode retirement.
    """
    for row in journal.values():
        ident=row.get('identity',{})
        if ident.get('kind')!='alert' or row['status']!='acknowledged': continue
        record=checkpoints['alert_state.json'].get('deliveries',{}).get(ident['key'])
        if not record or episode(record)!=ident['episode']: continue
        entry=record['destinations'].get(ident['destination'],{})
        if entry.get('status')=='acknowledged':
            if entry.get('message_id')!=row['receipts'][0]:
                # Retain conflict even if a later snapshot removes the record.
                row['settlement_conflict'] = anchors['alert_state.json']
                continue
            row.setdefault('settled_anchor',anchors['alert_state.json'])


def reconcile_acknowledged(scope, journal, epoch, checkpoints):
    """Apply exact authenticated receipts to matching durable records only.
    Any exposed, uncertain, unexposed or legacy row in current epoch blocks.
    No re-send, no guessed correspondence, no automatic clearing of old FIFO.
    """
    for op,row in journal.items():
        if row['epoch']!=epoch: continue
        ident=row.get('identity')
        if not ident or operation_id(scope,ident)!=op or row['status']!='acknowledged' or row.get('settlement_conflict'):
            raise VaultError('Unresolved or legacy operation requires separate review')
        kind=ident['kind']; payload=row['payload']; receipts=row['receipts']
        if kind=='alert':
            record=checkpoints['alert_state.json'].get('deliveries',{}).get(ident['key'])
            if not record or episode(record)!=ident['episode']:
                if row.get('settled_anchor'):
                    # A different/new episode must never be changed by old receipts.
                    continue
                raise VaultError('Exact alert episode no longer verifiable')
            if alert_text(record)!=payload['text'] or str(payload['chat_id'])!=ident['destination']:
                raise VaultError('Alert identity/payload mismatch')
            entry=record['destinations'].get(ident['destination'])
            if not entry or entry['status'] not in ('in_flight','uncertain','acknowledged') or (entry['status']=='acknowledged' and entry['message_id']!=receipts[0]):
                raise VaultError('Alert receipt conflicts with checkpoint')
            record['destinations'][ident['destination']]={'status':'acknowledged','message_id':receipts[0]}
        elif kind=='manual':
            m=checkpoints['manual_state.json']['manual']
            if str(m['owner'])!=ident['source'] or m['channel']!=ident['destination'] or _manual_ids(row['method'],payload)!=ident['ids'] or len(receipts)!=len(ident['ids']):
                raise VaultError('Manual receipt scope mismatch')
            for source,receipt in zip(ident['ids'],receipts):
                entry=m['records'].get(str(source))
                if not entry or entry['status'] not in ('in_flight','uncertain','acknowledged') or (entry['status']=='acknowledged' and entry['destination_id']!=receipt):
                    raise VaultError('Manual receipt conflicts with checkpoint')
                entry.update(status='acknowledged',destination_id=receipt)
        elif kind in ('edit','confirmation'):
            parent=journal.get(ident['parent'],{})
            if parent.get('status')!='acknowledged' or parent.get('identity',{}).get('kind')!=('alert' if kind=='edit' else 'manual'):
                raise VaultError('Missing parent receipt')
            if kind=='edit' and (payload['message_id']!=parent['receipts'][0] or receipts!=parent['receipts'] or str(payload['chat_id'])!=parent['identity']['destination']):
                raise VaultError('Edit receipt scope mismatch')
            if kind=='confirmation' and (str(payload['chat_id'])!=parent['identity']['source'] or payload['text']!='✅ Published to VIP. Source message ID(s): '+', '.join(map(str,parent['identity']['ids']))):
                raise VaultError('Confirmation receipt scope mismatch')
        else:
            raise VaultError('Unknown logical operation')
