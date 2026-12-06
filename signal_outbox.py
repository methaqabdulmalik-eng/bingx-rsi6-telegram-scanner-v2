"""F.1 local durable FIFO in the existing encrypted alert checkpoint.

One session lock, one dispatch writer; the scheduler only commits immutable
observations. Never hold the commit lock across a network operation. The
checkpoint stores queue and delivery state together, not two independent files.
"""
import copy
from datetime import datetime
from decimal import Decimal, InvalidOperation
import math
import threading
from delivery_state import SESSION_ID

KEY = 'signal_outbox'
MAX_ITEMS = 2048
MAX_ID = 2**63 - 1
FIELDS = frozenset(('symbol', 'timeframe', 'rsi', 'detected_at', 'detected_monotonic',
                    'signal_price', 'candle_time', 'candle_status', 'volume_text'))


class OutboxError(ValueError):
    pass


def empty():
    return {'version': 1, 'next_id': 1, 'items': []}


def _number(value):
    try:
        return type(value) in (float, int) and math.isfinite(value)
    except OverflowError:
        return False


def validate_snapshot(s):
    if not isinstance(s, dict) or set(s) != FIELDS:
        raise OutboxError('Invalid outbox snapshot shape')
    if (not isinstance(s['symbol'], str) or not s['symbol'] or len(s['symbol']) > 128
            or s['symbol'].upper() == 'RATS-USDT' or s['timeframe'] != '1h'
            or not _number(s['rsi']) or not 0 <= s['rsi'] <= 100
            or type(s['candle_time']) is not int or s['candle_time'] < 0
            or s['candle_status'] not in ('Live', 'Closed', 'Unknown')
            or not isinstance(s['volume_text'], str) or len(s['volume_text']) > 128):
        raise OutboxError('Invalid outbox observation')
    if not isinstance(s['detected_at'], str) or len(s['detected_at']) > 80:
        raise OutboxError('Invalid detection timestamp')
    try:
        if datetime.fromisoformat(s['detected_at']).utcoffset() is None:
            raise OutboxError('Detection timestamp must be timezone-aware')
        price = s['signal_price']
        if not isinstance(price, str) or len(price) > 128:
            raise OutboxError('Invalid outbox price')
        parsed = Decimal(price)
        if not parsed.is_finite() or parsed <= 0 or not math.isfinite(float(parsed)) or float(parsed) <= 0:
            raise OutboxError('Invalid outbox price')
    except (ValueError, TypeError, InvalidOperation, OverflowError) as exc:
        raise OutboxError('Invalid outbox timestamp or price') from exc
    mono = s['detected_monotonic']
    if mono is not None and (not _number(mono) or mono < 0):
        raise OutboxError('Invalid detection monotonic timestamp')


def validate_outbox(q):
    if (not isinstance(q, dict) or set(q) != {'version','next_id','items'}
            or type(q['version']) is not int or q['version'] != 1
            or type(q['next_id']) is not int or not 1 <= q['next_id'] <= MAX_ID
            or not isinstance(q['items'], list) or len(q['items']) > MAX_ITEMS):
        raise OutboxError('Invalid outbox schema or capacity')
    previous = None
    for e in q['items']:
        if (not isinstance(e, dict) or set(e) != {'id','session','snapshot'}
                or type(e['id']) is not int or not 1 <= e['id'] < q['next_id']
                or (previous is not None and e['id'] != previous + 1)
                or not isinstance(e['session'], str) or not 1 <= len(e['session']) <= 128):
            raise OutboxError('Invalid outbox sequence')
        validate_snapshot(e['snapshot'])
        previous = e['id']
    if previous is not None and previous != q['next_id'] - 1:
        raise OutboxError('Outbox tail does not match sequence')


def restore_observation(entry):
    s = copy.deepcopy(entry['snapshot'])
    s['detected_at'] = datetime.fromisoformat(s['detected_at'])
    if entry['session'] != SESSION_ID:
        s['detected_monotonic'] = None
    s['signal_price_decimal'] = s['signal_price']
    return s


class DurableOutbox:
    def __init__(self, checkpoint, state):
        self.checkpoint = checkpoint
        self._lock = threading.Lock()
        self.failed = False
        self._committed = copy.deepcopy(state)
        self._queue = self._committed.pop(KEY, empty())
        validate_outbox(self._queue)
        # Mutable worker state does not own the queue; only this coordinator does.
        state.pop(KEY, None)

    def _check(self):
        if self.failed:
            raise OutboxError('Outbox requires explicit recovery')

    def _persist(self, base, queue):
        self._check()
        try:
            validate_outbox(queue)
            data = copy.deepcopy(base)
            data.pop(KEY, None)
            data[KEY] = copy.deepcopy(queue)
            self.checkpoint.save(data)
        except Exception:
            self.failed = True
            raise
        self._committed = {k: v for k, v in data.items() if k != KEY}
        self._queue = data[KEY]

    def depth(self):
        """Cheap capacity snapshot; no copying or network I/O."""
        with self._lock:
            self._check()
            return len(self._queue['items'])

    def pending(self):
        with self._lock:
            self._check()
            return copy.deepcopy(self._queue['items'])

    def enqueue(self, snapshot):
        with self._lock:
            self._check()
            if len(self._queue['items']) >= MAX_ITEMS or self._queue['next_id'] >= MAX_ID:
                self.failed = True
                raise OutboxError('Outbox capacity exhausted; observation not accepted')
            q = copy.deepcopy(self._queue)
            e = {'id': q['next_id'], 'session': SESSION_ID, 'snapshot': copy.deepcopy(snapshot)}
            q['items'].append(e)
            q['next_id'] += 1
            self._persist(self._committed, q)
            return copy.deepcopy(e)

    def save_delivery_state(self, state):
        with self._lock:
            self._persist(state, self._queue)

    def complete(self, entry_id, state):
        with self._lock:
            self._check()
            if not self._queue['items'] or self._queue['items'][0]['id'] != entry_id:
                self.failed = True
                raise OutboxError('Outbox acknowledgement out of order')
            q = copy.deepcopy(self._queue)
            q['items'].pop(0)
            # Removing a queue entry and preserving its receipts are one commit.
            self._persist(state, q)
