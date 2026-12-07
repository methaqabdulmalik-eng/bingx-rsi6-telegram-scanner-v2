"""F.7c.1b.3c.1 signed synthetic manual admission in unified scope.

Replay uses the actual ManualPublisher.ingest against a memory checkpoint.
No transport, polling, copying, confirmation or real provider attestation.
Only whitelisted source metadata is persisted, never content or bot tokens.
"""
import copy
import hashlib
import hmac
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from timing_edit_ledger import TimingEditLedger
from attempt_postgres_ledger import evidence_body
from delta_ledger import LedgerError,canonical,sha,integer
from manual_publisher import ManualPublisher

MAX_MANUAL_RECORDS=2048

def sanitized_updates(updates,owner):
    if type(updates) is not list or not 1<=len(updates)<=100:
        raise LedgerError('bounded nonempty receiver batch required')
    normalized=[]
    seen=set()
    for u in updates:
        if not isinstance(u,dict) or not integer(u.get('update_id'),1,2**63-2):
            raise LedgerError('invalid update ID')
        uid=u['update_id']
        if uid in seen: raise LedgerError('duplicate update ID within batch')
        seen.add(uid)
        item={'update_id':uid}
        m=u.get('message')
        if isinstance(m,dict):
            sender=m.get('from'); chat=m.get('chat')
            if (isinstance(sender,dict) and isinstance(chat,dict)
                    and type(sender.get('id')) is int and sender['id']==owner
                    and sender.get('is_bot') is not True and chat.get('type')=='private'
                    and type(chat.get('id')) is int and chat['id']==owner):
                if not integer(m.get('message_id'),1,2**63-1):
                    raise LedgerError('invalid authorized source ID')
                msg={'message_id':m['message_id'],'from':{'id':owner,'is_bot':False},
                     'chat':{'id':owner,'type':'private'}}
                album=m.get('media_group_id')
                if isinstance(album,str) and album:
                    if len(album)>128: raise LedgerError('album ID too long')
                    msg['media_group_id']=album
                item['message']=msg
        normalized.append(item)
    return sorted(normalized,key=lambda u:u['update_id'])

class _MemoryCheckpoint:
    """Used only inside deterministic authenticated event replay."""
    def __init__(self,state): self.state=copy.deepcopy(state)
    def load(self): return copy.deepcopy(self.state)
    def verify(self): return None
    def save(self,state): self.state=copy.deepcopy(state)

def _forbid_transport(*args,**kw):
    raise LedgerError('manual admission cannot use transport')

class _NoRejection(Exception): pass

class ManualAdmissionLedger(TimingEditLedger):
    def __init__(self,connect,scope,key,public_key,reviewer_key,*,synthetic_only=False):
        super().__init__(connect,scope,key,public_key,reviewer_key,synthetic_only=synthetic_only)
        self.key=hmac.new(self.key,b'F.7c.1b.3c.1 manual admission',hashlib.sha256).digest()

    def _genesis_tag(self):
        return hmac.new(self.key,canonical(['manual-admission-v1-genesis',self.scope]),hashlib.sha256).hexdigest()

    def _aad(self,rev,previous):
        return canonical(['manual-admission-v1-event',self.scope,rev,previous])

    def _apply_event(self,state,event,previous):
        if event.get('kind')!='checkpoint' or event.get('action')!='manual_ingest':
            result=super()._apply_event(state,event,previous)
            if event.get('kind')=='checkpoint' and event.get('action')=='bind_fifo':
                state['manual_state']={'manual':{'owner':int(state['chats']['owner']),
                    'channel':state['chats']['channel'],'records':{},'cooldown_until':0}}
                state['manual_offset']=0
                state['manual_batch_sha']=None
            return result
        try:
            if set(event)!={'kind','action','at','epoch','token','updates','signature'}:
                raise LedgerError('exact manual admission fields required')
            self._guard_event(state,event)
            manual=state['manual_state']['manual']; owner=manual['owner']
            updates=event['updates']
            if sanitized_updates(updates,owner)!=updates:
                raise LedgerError('noncanonical receiver metadata')
            if updates[0]['update_id']<state['manual_offset']:
                raise LedgerError('stale or mixed receiver batch')
            sig=event['signature']
            if type(sig) is not str or len(sig)!=128:
                raise LedgerError('invalid fixture receiver signature')
            self.public_key.verify(bytes.fromhex(sig),evidence_body(self.scope,previous,event))
            cp=_MemoryCheckpoint(state['manual_state'])
            pub=ManualPublisher('unused-fixture-path',owner,manual['channel'],
                 _forbid_transport,_NoRejection,clock=lambda:event['at']/1000,checkpoint=cp)
            offset=pub.ingest(updates,record_offset=True)
            if offset!=updates[-1]['update_id']+1 or offset<=state['manual_offset']:
                raise LedgerError('invalid receiver offset')
            if len(pub.records)>MAX_MANUAL_RECORDS:
                raise LedgerError('manual admission capacity exhausted; batch not accepted')
            state['manual_state']=cp.state
            state['manual_offset']=offset
            state['manual_batch_sha']=sha(canonical(updates))
            state['clock']=event['at']
            return state
        except LedgerError:
            raise
        except Exception as exc:
            raise LedgerError('invalid manual admission event') from exc

    def ingest_manual(self,expected,token,signer,updates,*,reviewed=False,_fault=None):
        if (reviewed is not True or not isinstance(signer,Ed25519PrivateKey)
                or signer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=
                   self.public_key.public_bytes(Encoding.Raw,PublicFormat.Raw)):
            raise LedgerError('explicit fixture receiver required')
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            self._guard_event(state,dict(at=self._now(cur),epoch=state['epoch'],token=token))
            clean=sanitized_updates(updates,state['manual_state']['manual']['owner'])
            if sha(canonical(clean))==state['manual_batch_sha']:
                return expected,state['manual_offset']
            if clean[0]['update_id']<state['manual_offset']:
                raise LedgerError('stale or mixed receiver batch')
            cmd=dict(kind='checkpoint',action='manual_ingest',epoch=state['epoch'],token=token,updates=clean)
            cmd['signature']=signer.sign(evidence_body(self.scope,expected,cmd)).hex()
        return self.append(expected,cmd,_fault=_fault),clean[-1]['update_id']+1

    def manual_view(self,expected):
        with self._tx() as cur:
            state,_=self._replay(cur,expected)
            return copy.deepcopy(dict(state=state.get('manual_state'),offset=state.get('manual_offset'),
                   batch_sha=state.get('manual_batch_sha'),authorized_to_send=False))
