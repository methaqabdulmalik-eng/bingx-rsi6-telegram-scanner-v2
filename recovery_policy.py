"""F.2 conservative signal freshness gate. No automatic cross-session delivery.
The 120 s limit is a test candidate, not a production trading recommendation.
Review is evidence only; no review decision authorizes a send or edits history.
"""
from datetime import datetime, timezone
import math
import time
from delivery_state import SESSION_ID
from signal_outbox import OutboxError

CANDIDATE_MAX_AGE = 120

class FreshnessError(OutboxError):
    pass


def _finite(v):
    return type(v) in (int, float) and math.isfinite(v)


def age_seconds(snapshot, session, *, now, monotonic):
    try:
        stamp = snapshot['detected_at']
        if isinstance(stamp, str):
            stamp = datetime.fromisoformat(stamp)
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise FreshnessError('Invalid detection timestamp') from exc
    if not isinstance(stamp, datetime) or not isinstance(now, datetime) or stamp.utcoffset() is None or now.utcoffset() is None:
        raise FreshnessError('Unverified detection clock')
    wall = (now - stamp).total_seconds()
    if wall < 0 or not math.isfinite(wall):
        raise FreshnessError('Future or invalid detection time')
    if session != SESSION_ID:
        raise FreshnessError('Recovered observation requires explicit review')
    mono = snapshot.get('detected_monotonic')
    if not _finite(mono) or not _finite(monotonic) or mono < 0 or monotonic < mono:
        raise FreshnessError('Unverified monotonic detection clock')
    return max(wall, monotonic - mono)


class FreshnessPolicy:
    def __init__(self, max_age=CANDIDATE_MAX_AGE, *, clock=None, mono=None):
        if not _finite(max_age) or not 0 < max_age <= 3600:
            raise ValueError('Invalid candidate signal age')
        self.max_age = max_age
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.mono = mono or time.monotonic

    def check(self, snapshot, session):
        if age_seconds(snapshot, session, now=self.clock(), monotonic=self.mono()) > self.max_age:
            raise FreshnessError('Signal age exceeded candidate limit; preserve for review')

    def preflight(self, pending, state):
        # Hold the entire session, preserving the FIFO and delivery evidence.
        # No neutral/reversal can silently retire old pending delivery evidence.
        if state.get("signal_quarantine"):
            raise FreshnessError("Quarantine requires explicit isolated runtime or review")
        for entry in pending:
            self.check(entry['snapshot'], entry['session'])
        for record in state.get('deliveries', {}).values():
            if any(x['status'] in ('pending','in_flight','uncertain') for x in record['destinations'].values()):
                self.check(record['snapshot'], record['session'])


def review_recovered(original, current, *, active, now, max_age=CANDIDATE_MAX_AGE):
    """Classify a fresh independently validated market snapshot; never send.
    Caller must use actual validated 100-candle scan and verified contract list.
    A match is not proof the intervening zone stayed continuous.
    """
    if not isinstance(original,dict) or not isinstance(original.get("symbol"),str):
        return "unverified_market"
    if active is not True or original["symbol"].upper() == "RATS-USDT":
        return 'contract_not_active'
    if not isinstance(current,dict) or current.get('symbol') != original.get('symbol') or current.get('timeframe') != '1h' or original.get('timeframe') != '1h' or type(current.get('candle_count')) is not int or current['candle_count'] != 100 or current.get('candle_status') not in ('Live','Closed'):
        return 'unverified_market'
    try:
        if not _finite(max_age) or not 0 < max_age <= 3600:
            return "unverified_market"
        age = age_seconds(current, SESSION_ID, now=now, monotonic=time.monotonic())
        a,b = original['rsi'],current['rsi']
        if not all(_finite(x) and 0 <= x <= 100 for x in (a,b)) or age > max_age:
            return 'unverified_market'
        old_time=original['candle_time']; new_time=current['candle_time']
        if type(old_time) is not int or type(new_time) is not int or old_time < 0 or new_time < old_time:
            return 'unverified_market'
    except (ValueError,TypeError,KeyError,OverflowError):
        return 'unverified_market'
    zone=lambda x: 'long' if x <= 5 else 'short' if x >= 98 else 'neutral'
    if zone(a) != zone(b):
        return 'zone_changed'
    return 'same_zone_review_required'
