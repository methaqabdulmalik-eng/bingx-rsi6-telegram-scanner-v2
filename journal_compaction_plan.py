"""F.5.5a standalone synthetic planning prototype. Never mutates a vault.
Caller must supply independently authenticated pinned head/checkpoints. No live
admission integration, deletion, provider, or production authorization.
"""
import hashlib
import hmac
import json
import re
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAX_ROWS = 4096
MAX_BYTES = 64 * 1024 * 1024

class PlanError(ValueError):
    pass

def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def operation_id(scope, identity):
    # Matches operation_identity.operation_id at baseline 9277697.
    return digest(['F.3.4-logical-v1', scope, identity])

def _hex(s):
    return isinstance(s,str) and re.fullmatch(r'[0-9a-f]{64}',s) is not None

def _pin(pin):
    if not isinstance(pin,dict) or set(pin)!={'revision','sha256'} or type(pin['revision']) is not int or not 1<=pin['revision']<2**63 or not _hex(pin['sha256']):
        raise PlanError('Invalid pin')

def _anchor(a):
    return isinstance(a,list) and len(a)==2 and type(a[0]) is int and a[0]>0 and _hex(a[1])

def _one_receipt(row):
    ids=row.get('receipts'); return isinstance(ids,list) and len(ids)==1 and type(ids[0]) is int and ids[0]>0

def build_plan(scope, pin, head, alert, *, reviewed=False, synthetic_only=False):
    """Return proposed archive rows and exact ID tombstones. Inputs untouched.

    Conservative: only past-epoch, settled alert+edit pairs, no active delivery
    or zone for their key, no pending FIFO, no manual/rejection compaction.
    An absent live row alone is NOT evidence of safety. No apply operation.
    """
    _pin(pin)
    if reviewed is not True or synthetic_only is not True: raise PlanError('Explicit synthetic review required')
    if not isinstance(scope,str) or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',scope): raise PlanError('Invalid scope')
    if not isinstance(head,dict) or head.get('scope')!=scope or head.get('version')!=1 or 'owner' not in head or head['owner'] is not None: raise PlanError('Unowned matching head required')
    epoch=head.get('epoch'); journal=head.get('journal'); anchors=head.get('anchors')
    if type(epoch) is not int or epoch<0 or not isinstance(journal,dict) or len(journal)>MAX_ROWS or not isinstance(anchors,dict) or not _anchor(anchors.get('alert_state.json')): raise PlanError('Invalid head')
    anchor=anchors['alert_state.json']
    if not isinstance(alert,dict) or digest({'generation':anchor[0],'state':alert})!=anchor[1]: raise PlanError('Alert anchor mismatch')
    # The adapter must verify exact checkpoint schema before calling this planner.
    queue=alert.get('signal_outbox'); zones=alert.get('zones'); deliveries=alert.get('deliveries',{})
    if not isinstance(queue,dict) or queue.get('version')!=1 or queue.get('items')!=[] or not isinstance(zones,dict) or not isinstance(deliveries,dict): raise PlanError('Explicit empty FIFO and valid checkpoint required')
    if alert.get('signal_quarantine',{}).get('blocked'): raise PlanError('Quarantine requires review')
    children={}; targets={}
    for op,row in journal.items():
        if not isinstance(row,dict): raise PlanError('Invalid journal row')
        ident=row.get('identity'); status=row.get('status'); e=row.get('epoch')
        if not isinstance(ident,dict) or operation_id(scope,ident)!=op or status not in ('acknowledged','retired_rejection') or row.get('settlement_conflict') or type(e) is not int or not 0<e<=epoch: raise PlanError('Unresolved, legacy, or conflicting evidence')
        kind=ident.get('kind')
        if kind not in ('alert','edit','manual','confirmation'): raise PlanError('Unknown operation')
        if kind in ('edit','confirmation'):
            parent=ident.get('parent')
            if not _hex(parent) or parent not in journal: raise PlanError('Missing parent')
            children.setdefault(parent,[]).append(op)
        if kind=='alert' and status=='acknowledged':
            if not _one_receipt(row): raise PlanError('Invalid alert receipt')
            dest=ident.get('destination')
            if not isinstance(dest,str) or not dest: raise PlanError('Invalid destination')
            targets.setdefault((dest,row['receipts'][0]),[]).append(op)
    selected={}
    for op,row in journal.items():
        i=row['identity']; key=i.get('key'); settled=row.get('settled_anchor')
        if i['kind']!='alert' or row['epoch']>=epoch or row['status']!='acknowledged' or not _anchor(settled) or settled[0]>anchor[0] or (settled[0]==anchor[0] and settled[1]!=anchor[1]): continue
        if not isinstance(key,str) or not key or key in zones or key in deliveries or not _hex(i.get('episode')): continue
        if set(i)!={'kind','key','episode','destination'} or row.get('method')!='sendMessage': continue
        p=row.get('payload',{}); dest=i['destination']; mid=row['receipts'][0]
        if not isinstance(p,dict) or str(p.get('chat_id'))!=dest or p.get('parse_mode')!='HTML' or not isinstance(p.get('text'),str) or not p['text']: continue
        if len(targets[(dest,mid)])!=1 or len(children.get(op,[]))!=1: continue
        child=children[op][0]; edit=journal[child]; ei=edit['identity']; ep=edit.get('payload',{})
        if ei!={'kind':'edit','parent':op,'destination':dest} or edit['epoch']!=row['epoch'] or edit['status']!='acknowledged' or edit.get('method')!='editMessageText' or not _one_receipt(edit) or edit['receipts']!=[mid] or children.get(child): continue
        if not isinstance(ep,dict) or str(ep.get('chat_id'))!=dest or type(ep.get('message_id')) is not int or ep['message_id']!=mid or ep.get('parse_mode')!='HTML' or not isinstance(ep.get('text'),str) or not ep['text']: continue
        selected[op]=row; selected[child]=edit
    # Copy via serialization to prevent alias mutation; IDs only are not enough
    # for production: the future guard must consult target and identity indexes.
    rows=json.loads(canonical(selected))
    tombstones={op:{'row_sha256':digest(row),'identity':row['identity'],'receipts':row['receipts']} for op,row in rows.items()}
    return {'version':1,'scope':scope,'pin':dict(pin),'head_sha256':digest(head),'alert_anchor':list(anchor),'rows':rows,'tombstones':tombstones,'projected_free_slots':len(rows)}

def _binding(scope, pin, key):
    _pin(pin)
    if not isinstance(key,bytes) or len(key)!=32: raise PlanError('Invalid key')
    return hmac.new(key,b'F.5.5a plan archive v1',hashlib.sha256).digest(),canonical(['F.5.5a',scope,pin])

def seal_plan(plan, key):
    k,aad=_binding(plan['scope'],plan['pin'],key); plain=canonical(plan)
    if len(plain)>MAX_BYTES: raise PlanError('Plan too large')
    nonce=secrets.token_bytes(12); return nonce+AESGCM(k).encrypt(nonce,plain,aad)

def verify_plan(blob, key, scope, pin, head, alert, *, reviewed=False, synthetic_only=False):
    k,aad=_binding(scope,pin,key)
    if not isinstance(blob,bytes) or not 28<=len(blob)<=MAX_BYTES+28: raise PlanError('Invalid archive size')
    try: actual=json.loads(AESGCM(k).decrypt(blob[:12],blob[12:],aad))
    except (InvalidTag,ValueError,UnicodeError) as exc: raise PlanError('Archive invalid') from exc
    expected=build_plan(scope,pin,head,alert,reviewed=reviewed,synthetic_only=synthetic_only)
    if canonical(actual)!=canonical(expected): raise PlanError('Plan no longer matches exact inputs')
    return expected
