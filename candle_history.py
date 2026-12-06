"""Bounded REST history repair. No synthetic candles, no independent transport.

Only the initial recent response supplies the newest candle. Historical pages
may fill missing timestamps, never replace its snapshot or advance its anchor.
"""
import logging
from decimal import Decimal

from bingx_client import BingXRequestError
from market_data import INTERVAL_MS, MIN_EPOCH_MS, MarketDataError, integer, validate_klines

KLINE_PATH = '/openApi/swap/v3/quote/klines'
MAX_BACKFILL_REQUESTS = 2
FIELDS = ('open', 'high', 'low', 'close', 'volume')


def launch_metadata(rows, eligible):
    """Ignore missing/conflicting launch metadata; never infer listing from length."""
    selected = set(eligible)
    seen = {}
    for row in rows:
        symbol = row['symbol'].upper()
        if symbol not in selected:
            continue
        try:
            stamp = integer(row.get('launchTime'), 'launchTime')
            if stamp < MIN_EPOCH_MS:
                stamp = None
        except MarketDataError:
            stamp = None
        if symbol in seen and seen[symbol] != stamp:
            stamp = None
        seen[symbol] = stamp
    return {k: v for k, v in seen.items() if v is not None}


def fetch_history(get, symbol, interval, count, *, clock_ms, stop_requested,
                  launch_ms=None, metric=lambda name: None):
    step = INTERVAL_MS[interval]
    params = {'symbol': symbol, 'interval': interval, 'limit': count}

    def request(extra):
        if stop_requested():
            raise BingXRequestError('History request deferred for session shutdown',
                                    retryable=True, deferred=True)
        start = clock_ms()
        rows = get(KLINE_PATH, {**params, **extra})
        end = clock_ms()
        if end < start:
            raise MarketDataError('Local clock moved backwards during request')
        return rows, start, end

    raw, requested, observed = request({})
    if not isinstance(raw, list):
        raise MarketDataError('No kline list')
    if not raw:
        metric('history_empty_unverified')
        raise MarketDataError(f'Not enough candles: 0/{count}; empty history, cause unverified')
    try:
        initial = validate_klines(raw, interval, min_count=1, limit=count,
                                  requested_ms=requested, observed_ms=observed,
                                  require_contiguous=False)
    except MarketDataError as exc:
        metric('history_invalid_initial')
        if len(raw) < count:
            raise MarketDataError(f'Not enough candles: invalid initial history {len(raw)}/{count}; {exc}') from exc
        raise
    anchor = initial[-1]['time']
    if initial[-1]['status'] == 'Unknown':
        raise MarketDataError('Candle boundary finality unknown')
    window = tuple(anchor - i * step for i in reversed(range(count)))
    target = set(window)
    rows = {integer(row['time'], 'candle time'): dict(row) for row in raw}
    if any((anchor - ts) % step for ts in rows):
        raise MarketDataError('Candle gap or irregular spacing')
    rows = {ts: row for ts, row in rows.items() if ts in target}

    def missing():
        return [ts for ts in window if ts not in rows]

    def recent_listing():
        # A launch timestamp is corroboration, not evidence that every missing
        # earlier candle is an API failure or that the exchange has no history.
        earliest = min(rows)
        return (launch_ms is not None and window[0] < launch_ms <= requested
                and earliest <= launch_ms < earliest + step
                and all(ts < earliest for ts in missing()))

    def finish(final_observed):
        if final_observed < observed:
            raise MarketDataError('Local clock moved backwards during backfill')
        if final_observed >= anchor + 2 * step:
            raise MarketDataError('Stale candle history after backfill')
        result = validate_klines([rows[ts] for ts in window], interval,
                                 min_count=count, limit=count,
                                 requested_ms=requested, observed_ms=final_observed)
        if result[-1]['status'] == 'Unknown':
            raise MarketDataError('Candle boundary finality unknown after backfill')
        return result

    if not missing():
        return finish(observed)
    metric('history_repair_needed')
    final_observed = observed
    for _ in range(MAX_BACKFILL_REQUESTS):
        absent = missing()
        if not absent or recent_listing():
            break
        # First contiguous missing segment; end just before next opening. The
        # final exact timestamp check handles inclusive/exclusive API boundaries.
        first = last = absent[0]
        for ts in absent[1:]:
            if ts != last + step:
                break
            last = ts
        if first < MIN_EPOCH_MS:
            raise MarketDataError('Historical window outside supported epoch')
        metric('history_backfill_requests')
        page, start, end = request({'startTime': first, 'endTime': last + step - 1})
        if start < final_observed:
            raise MarketDataError('Local clock moved backwards during backfill')
        final_observed = end
        if not isinstance(page, list):
            raise MarketDataError('Invalid historical kline list')
        if not page:
            metric('history_backfill_empty')
            break
        validated = validate_klines(page, interval, min_count=1, limit=count,
                                    requested_ms=start, observed_ms=end,
                                    require_contiguous=False, require_fresh=False)
        page_rows = {integer(row['time'], 'candle time'): row for row in page}
        added = 0
        for candle in validated:
            ts = candle['time']
            if ts >= anchor or ts not in target or candle['status'] != 'Closed':
                raise MarketDataError('Historical candle outside closed target window')
            row = page_rows[ts]
            if ts in rows:
                if any(Decimal(str(rows[ts][f])) != Decimal(str(row[f])) for f in FIELDS):
                    raise MarketDataError('Conflicting overlapping historical candle')
            elif first <= ts <= last:
                rows[ts] = dict(row)
                added += 1
            else:
                raise MarketDataError('Historical candle outside requested gap')
        if not added:
            metric('history_backfill_no_progress')
            break
        metric('history_backfill_progress')
    if missing():
        cause = 'recent_listing_metadata_consistent' if recent_listing() else 'incomplete_history_unverified_cause'
        metric('history_' + cause)
        logging.warning('History unavailable %s %s: %s (%d/%d)', symbol, interval, cause, len(rows), count)
        raise MarketDataError(f'Not enough candles: {len(rows)}/{count}; {cause}')
    result = finish(final_observed)
    metric('history_backfill_recovered')
    return result
