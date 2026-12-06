"""P11 durable manual publishing queue, single receiver writer.
Only source identifiers are stored; never store message content or bot token.
"""
import copy
import logging
import math
import time
from pathlib import Path

import requests
from state_store import load_checkpoint, save_checkpoint
from dispatch_control import BotCooldownDeferred, JournalCapacityDeferred

STATUSES = {'pending', 'in_flight', 'acknowledged', 'failed', 'uncertain'}
MAX_ATTEMPTS = 4
ALBUM_SETTLE = 2.0


def positive_int(value):
    return type(value) is int and value > 0


def finite(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


class ManualPublisher:
    def __init__(self, path, allowed_user, channel, api, rejected_type, clock=time.time, metrics=None, checkpoint=None, stop_requested=lambda: False):
        self.path = Path(path)
        self.allowed_user = allowed_user
        self.channel = str(channel)
        self.api = api
        self.rejected_type = rejected_type
        self.clock = clock
        self.metrics = metrics
        self.checkpoint = checkpoint
        self.stop_requested = stop_requested
        self.state = checkpoint.load() if checkpoint is not None else load_checkpoint(self.path)
        if 'manual' not in self.state:
            if checkpoint is not None or self.state != {'zones': {}}:
                raise ValueError('Unexpected manual checkpoint')
            self.state['manual'] = {'owner': allowed_user, 'channel': self.channel,
                                    'records': {}, 'cooldown_until': 0}
        self.validate(self.state)
        if any(r['status'] == 'in_flight' for r in self.records.values()):
            candidate = copy.deepcopy(self.state)
            for r in candidate['manual']['records'].values():
                if r['status'] == 'in_flight':
                    r['status'] = 'uncertain'
                    logging.warning('P11 recovered ambiguous manual publication')
            self.commit(candidate)

    @property
    def records(self):
        return self.state['manual']['records']

    def validate(self, state):
        m = state['manual']
        if (type(m['owner']) is not int or m['owner'] != self.allowed_user or
                m['channel'] != self.channel or not isinstance(m['records'], dict) or
                not finite(m['cooldown_until'])):
            raise ValueError('Manual checkpoint configuration mismatch or corruption')
        if 'receiver_batch' in m:
            proof=m['receiver_batch']
            if (not isinstance(proof,dict) or set(proof)!={'next_offset','update_ids'}
                    or not isinstance(proof['update_ids'],list) or not 1<=len(proof['update_ids'])<=100
                    or any(not positive_int(i) or i>=2**63-1 for i in proof['update_ids'])
                    or sorted(set(proof['update_ids']))!=proof['update_ids']
                    or type(proof['next_offset']) is not int
                    or proof['next_offset']!=proof['update_ids'][-1]+1):
                raise ValueError('Invalid durable receiver batch')
        for k, r in m['records'].items():
            if (not isinstance(r, dict) or not positive_int(r['message_id']) or
                    k != str(r['message_id']) or r['status'] not in STATUSES or
                    not (r['album'] is None or isinstance(r['album'], str)) or
                    not finite(r['ready_at']) or type(r['attempts']) is not int or
                    not 0 <= r['attempts'] <= MAX_ATTEMPTS):
                raise ValueError('Invalid manual record')
            if r['status'] == 'acknowledged' and not positive_int(r.get('destination_id')):
                raise ValueError('Missing manual delivery receipt')

    def commit(self, candidate):
        self.validate(candidate)
        if self.checkpoint is not None:
            self.checkpoint.save(candidate)
        else:
            save_checkpoint(self.path, candidate)
        self.state = candidate

    def ingest(self, updates, *, record_offset=False):
        """Persist accepted source IDs before advancing the caller's polling offset."""
        if self.checkpoint is not None:
            self.checkpoint.verify()  # do not acknowledge offsets against lost state
        if not isinstance(updates, list):
            raise ValueError('Invalid update list')
        candidate = copy.deepcopy(self.state)
        records = candidate['manual']['records']
        now = self.clock()
        changed = False
        accepted = 0
        max_id = None
        for update in updates:
            if not isinstance(update, dict) or not positive_int(update.get('update_id')):
                raise ValueError('Invalid update identifier')
            uid = update['update_id']
            max_id = uid if max_id is None else max(max_id, uid)
            msg = update.get('message')
            if not isinstance(msg, dict):
                continue
            sender, chat = msg.get('from'), msg.get('chat')
            if (not isinstance(sender, dict) or not isinstance(chat, dict) or
                    type(sender.get('id')) is not int or sender['id'] != self.allowed_user or
                    sender.get('is_bot') is True or chat.get('type') != 'private' or
                    type(chat.get('id')) is not int or chat['id'] != self.allowed_user):
                continue
            mid = msg.get('message_id')
            if not positive_int(mid):
                raise ValueError('Invalid authorized source message ID')
            key = str(mid)
            if key in records:
                continue
            album = msg.get('media_group_id')
            if not isinstance(album, str) or not album:
                album = None
            ready = now + ALBUM_SETTLE if album else now
            records[key] = {'message_id': mid, 'album': album, 'ready_at': ready,
                            'attempts': 0, 'status': 'pending'}
            if album:
                # Only extend the window for new, not-yet-attempted album members.
                for r in records.values():
                    if r['album'] == album and r['status'] == 'pending' and r['attempts'] == 0:
                        r['ready_at'] = ready
            changed = True
            accepted += 1
        if record_offset and max_id is not None:
            # Same atomic mirrored save as accepted source IDs, even for ignored
            # or already-known updates. No message contents stored.
            candidate['manual']['receiver_batch'] = {'next_offset':max_id+1,
                'update_ids':sorted({u['update_id'] for u in updates})}
            changed = True
        if changed:
            self.commit(candidate)
            if self.metrics is not None:
                self.metrics.add("manual_accepted", accepted)
        return None if max_id is None else max_id + 1

    def poll_timeout(self):
        return 1 if any(r['status'] == 'pending' for r in self.records.values()) else 20

    def _next_batch(self):
        now = self.clock()
        if now < self.state['manual']['cooldown_until']:
            return []
        pending = sorted((r for r in self.records.values() if r['status'] == 'pending'),
                         key=lambda r: r['message_id'])
        for r in pending:
            if now < r['ready_at']:
                continue
            if not r['album']:
                return [str(r['message_id'])]
            group = [x for x in pending if x['album'] == r['album'] and x['attempts'] == r['attempts']]
            if all(x['ready_at'] <= now for x in group):
                return [str(x['message_id']) for x in group[:100]]
        return []

    def run_one(self):
        """At most one batch per iteration so incoming updates are not starved."""
        if self.stop_requested():
            return False
        keys = self._next_batch()
        if not keys:
            if self.checkpoint is not None:
                self.checkpoint.verify()  # detect loss even while idle
            return False
        previous = self.state
        candidate = copy.deepcopy(self.state)
        records = candidate['manual']['records']
        for key in keys:
            records[key]['status'] = 'in_flight'
            records[key]['attempts'] += 1
        self.commit(candidate)  # no network before durable intent
        if self.stop_requested():
            # No copy was attempted; safely preserve the pending batch. If this
            # write fails, the durable in-flight record stays conservative.
            self.commit(previous)
            return False
        ids = [int(k) for k in keys]
        if self.metrics is not None:
            self.metrics.add("manual_batch_attempts")
            self.metrics.add("manual_item_attempts", len(ids))
        payload = {'chat_id': self.channel, 'from_chat_id': self.allowed_user}
        method = 'copyMessage' if len(ids) == 1 else 'copyMessages'
        payload.update({'message_id': ids[0]} if len(ids) == 1 else {'message_ids': ids})
        outcome = 'uncertain'
        received = []
        delay = 0
        deferred_before_transport = False
        try:
            response = self.api(method, payload)
            results = [response] if len(ids) == 1 else response
            if isinstance(results, list):
                received = [x['message_id'] for x in results if isinstance(x, dict) and positive_int(x.get('message_id'))]
                if len(results) == len(ids) == len(received) and len(set(received)) == len(ids):
                    outcome = 'acknowledged'
        except (BotCooldownDeferred, JournalCapacityDeferred) as exc:
            delay = max(1, exc.seconds)
            outcome = 'pending'
            deferred_before_transport = True
        except self.rejected_type as exc:
            if exc.code == 429:
                delay = max(1, exc.retry_after)
                outcome = 'pending'
            else:
                outcome = 'failed'
        except requests.exceptions.ConnectTimeout:
            delay = 2 ** self.records[keys[0]]['attempts']
            outcome = 'pending'
        except Exception as exc:
            logging.warning('P11 ambiguous manual publish type=%s', type(exc).__name__)
        candidate = copy.deepcopy(self.state)
        records = candidate['manual']['records']
        now = self.clock()
        for i, key in enumerate(keys):
            r = records[key]
            if deferred_before_transport:
                r['attempts'] -= 1  # no transport attempted
            r['status'] = 'failed' if outcome == 'pending' and r['attempts'] >= MAX_ATTEMPTS else outcome
            if outcome == 'acknowledged':
                r['destination_id'] = received[i]
            elif outcome == 'pending':
                r['ready_at'] = now + delay
            elif outcome == 'uncertain' and received:
                # Partial copy response does not identify which source was skipped.
                r['partial_receipts'] = received
        if outcome == 'pending' and delay:
            candidate['manual']['cooldown_until'] = max(candidate['manual']['cooldown_until'], now + delay)
        self.commit(candidate)  # if this fails, stop receiver; never reissue the copy
        final = self.records[keys[0]]['status']
        if self.metrics is not None:
            self.metrics.add('manual_' + final, len(ids))
        logging.info('P11 manual publication count=%s outcome=%s', len(ids), final)
        if not self.stop_requested() and final != 'pending' and not (outcome == 'pending' and delay):
            text = {'acknowledged': '✅ Published to VIP', 'failed': '❌ VIP publish failed',
                    'uncertain': '⚠️ VIP publish outcome uncertain; check channel before resending'}[final]
            try:
                self.api('sendMessage', {'chat_id': self.allowed_user,
                                        'text': f'{text}. Source message ID(s): {", ".join(keys)}'})
            except Exception as exc:
                if self.metrics is not None:
                    self.metrics.add('manual_confirmation_failed')
                logging.warning('P11 private confirmation failed type=%s', type(exc).__name__)
        return True
