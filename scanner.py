
import logging
import os
import signal
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import requests
from requests.adapters import HTTPAdapter
from bingx_client import BingXClient
from scan_engine import scan_pairs, next_cycle_delay
from candle_history import fetch_history, launch_metadata

from market_data import MarketDataError, eligible_contracts, validate_klines, number, integer, MIN_EPOCH_MS
from rsi_engine import calculate_rsi as wilder_rsi
from message_formatter import build_message, volume_text as format_volume_snapshot
from delivery_state import new_record, restore_fields, SESSION_ID
from signal_outbox import DurableOutbox, OutboxError, restore_observation, KEY as OUTBOX_KEY
from recovery_policy import FreshnessPolicy, FreshnessError
from state_store import load_checkpoint, save_checkpoint, SessionCheckpoint, session_lock, StateRecoveryError
from manual_publisher import ManualPublisher
from receiver_supervisor import ReceiverSupervisor, ReceiverOutcome, ReceiverFailure
from security import METHODS, validate_config, protect_logging
from monitoring import SessionMetrics, private_summary
from dispatch_control import BotCooldownDeferred
import json


# ============================================================
# BingX RSI 6 Telegram Scanner
# REST API + Telegram Private Message Forwarding
# GitHub Actions - Bounded Continuous Session
# ============================================================

BASE_URL = "https://open-api.bingx.com"
TELEGRAM_API = "https://api.telegram.org/bot"

STATE_FILE = Path("alert_state.json")
MANUAL_STATE_FILE = Path("manual_state.json")
LOCAL_TZ = ZoneInfo("Asia/Aden")


# ============================================================
# ORIGINAL RSI SETTINGS - PRESERVED
# ============================================================

RSI_LENGTH = 6

TIMEFRAMES = {
    "1h": {
        "interval": "1h",
        "long": 5.0,
        "short": 98.0,
    },
}

KLINE_LIMIT = 100
MAX_WORKERS = 4  # P06: bounded in-flight pairs; P05 serializes HTTP transport



# ============================================================
# TELEGRAM CONFIGURATION
# ============================================================

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
TELEGRAM_CHANNEL_ID = os.getenv("TELEGRAM_CHANNEL_ID", "")
try:
    TELEGRAM_ALLOWED_USER_ID = int(os.getenv("TELEGRAM_ALLOWED_USER_ID", ""))
except ValueError:
    TELEGRAM_ALLOWED_USER_ID = None  # fail closed at startup without exposing input


# ============================================================
# LOGGING
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
protect_logging(TELEGRAM_BOT_TOKEN)


# ============================================================
# THREADING AND RATE LIMITERS
# ============================================================

_thread_local = threading.local()

_bingx_client = BingXClient(BASE_URL)

_telegram_stop_event = threading.Event()
_session_stop_event = threading.Event()
_session_deadline = None
_telegram_update_offset = None
_metrics = SessionMetrics()
_contract_launch_snapshot = ({}, 0)
_alert_checkpoint = None
_signal_outbox = None
_freshness_policy = None
_session_publisher = None
_receiver_start_lock = threading.Lock()
_active_receiver = None


# ============================================================
# HTTP SESSION
# ============================================================

def get_session():
    """One reusable HTTP session per worker thread."""

    if not hasattr(_thread_local, "session"):

        session = requests.Session()
        session.trust_env = False

        # P05: the client owns every retry; adapters must not bypass pacing.
        adapter = HTTPAdapter(max_retries=0, pool_connections=30, pool_maxsize=30)

        session.mount("https://", adapter)

        _thread_local.session = session

    return _thread_local.session


# ============================================================
# BINGX REQUEST PACING
# ============================================================

def bingx_get(path, params=None):
    return _bingx_client.get(get_session, path, params, stop_requested=session_stopping)


# ============================================================
# STATE MANAGEMENT
# ============================================================

def load_state():
    return _alert_checkpoint.load() if _alert_checkpoint is not None else load_checkpoint(STATE_FILE)


def save_state(state):
    if _alert_checkpoint is None:
        save_checkpoint(STATE_FILE, state)
        return
    try:
        if _signal_outbox is not None:
            _signal_outbox.save_delivery_state(state)
        else:
            _alert_checkpoint.save(state)
    except Exception:
        logging.error("State checkpoint write or verification failed; stopping session for explicit recovery")
        request_session_stop()
        raise


# ============================================================
# BINGX CONTRACTS
# ============================================================

def get_active_usdt_contracts():

    data = bingx_get(
        "/openApi/swap/v2/quote/contracts"
    )

    global _contract_launch_snapshot
    symbols = eligible_contracts(data)
    _contract_launch_snapshot = (launch_metadata(data, symbols), time.monotonic())
    return symbols


def get_24h_ticker_map():

    data = bingx_get(
        "/openApi/swap/v2/quote/ticker"
    )

    if isinstance(data, dict):
        data = [data]

    if not isinstance(data, list):
        logging.warning("Invalid ticker list; 24h volume unavailable")
        return {}

    result = {}
    duplicates = set()
    for item in data:
        if not isinstance(item, dict) or not isinstance(item.get("symbol"), str) or not item["symbol"].strip():
            logging.warning("Invalid ticker row; 24h volume unavailable for row")
            continue
        symbol = item["symbol"].upper()
        if symbol in result or symbol in duplicates:
            duplicates.add(symbol)
            result.pop(symbol, None)
            logging.warning("Duplicate ticker for %s; 24h volume unavailable", symbol)
            continue
        item = dict(item)
        try:
            raw_volume = item.get("quoteVolume")
            item["quoteVolume"] = number(raw_volume, "quoteVolume", allow_zero=True)
            item["quoteVolume_decimal"] = str(raw_volume)
        except MarketDataError:
            logging.warning("Invalid 24h quote volume for %s; using N/A", symbol)
            item["quoteVolume"] = None
            item["quoteVolume_decimal"] = None
        try:
            close_ms = integer(item.get("closeTime"), "ticker closeTime")
            if close_ms < MIN_EPOCH_MS:
                raise MarketDataError("Invalid ticker closeTime epoch")
            item["quoteVolume_close_ms"] = close_ms
        except MarketDataError:
            item["quoteVolume_close_ms"] = None
            logging.warning("Invalid/missing ticker closeTime for %s; freshness unavailable", symbol)
        result[symbol] = item
    return result


# ============================================================
# KLINES
# ============================================================

def get_klines(symbol, interval):

    if interval != "1h" or symbol.upper() == "RATS-USDT":
        raise MarketDataError("Excluded symbol or timeframe")
    launches, observed_mono = _contract_launch_snapshot
    launch = launches.get(symbol.upper()) if 0 <= time.monotonic() - observed_mono <= 3600 else None
    try:
        return fetch_history(bingx_get, symbol, interval, KLINE_LIMIT,
                             clock_ms=lambda: time.time_ns() // 1_000_000,
                             stop_requested=session_stopping, launch_ms=launch,
                             metric=_metrics.add)
    except MarketDataError as exc:
        raise MarketDataError(f"{symbol} {interval}: {exc}") from exc



# ============================================================
# RSI CALCULATION - WILDER METHOD (P04)
# ============================================================

def calculate_rsi(closes, length=RSI_LENGTH):
    return wilder_rsi(closes, length)


# ============================================================
# SCAN ONE SYMBOL
# ============================================================

def scan_one_timeframe(symbol, timeframe):
    """One pair; propagate failures so P06 can account for and reschedule them."""
    candles = get_klines(symbol, TIMEFRAMES[timeframe]["interval"])
    if len(candles) != KLINE_LIMIT:
        raise MarketDataError(f"Not enough candles: {len(candles)}/{KLINE_LIMIT}")
    if candles[-1]["status"] not in ("Live", "Closed"):
        raise MarketDataError("Candle boundary finality unknown")
    rsi = calculate_rsi([candle.get("close_decimal", candle["close"]) for candle in candles])
    return {
        "symbol": symbol,
        "timeframe": timeframe,
        "rsi": rsi,
        "detected_at": datetime.now(LOCAL_TZ),
        "detected_monotonic": time.monotonic(),
        "signal_price": candles[-1]["close"],
        "signal_price_decimal": candles[-1].get("close_decimal", str(candles[-1]["close"])),
        "candle_time": candles[-1]["time"],
        "candle_status": candles[-1]["status"],
        "candle_count": len(candles),
        "rsi_history_status": ("short_history" if len(candles) < KLINE_LIMIT else "requested_history"),
    }


def scan_one_symbol(symbol):
    """Compatibility helper for earlier tests/tools; production uses pair scheduler."""
    output = []
    for timeframe in TIMEFRAMES:
        try:
            output.append(scan_one_timeframe(symbol, timeframe))
        except Exception as exc:
            logging.warning("Skip %s %s: %s", symbol, timeframe, type(exc).__name__)
    return output


# ============================================================
# LATEST PRICE
# ============================================================

def get_latest_price(symbol):

    data = bingx_get(
        "/openApi/swap/v1/ticker/price",
        {"symbol": symbol},
    )

    if isinstance(data, list):

        matches = [item for item in data if isinstance(item, dict) and item.get("symbol") == symbol]
        if len(matches) != 1:
            raise MarketDataError(f"Expected one latest price for {symbol}, got {len(matches)}")
        data = matches[0]

    if (
        not isinstance(data, dict)
        or data.get("price") is None
    ):

        raise RuntimeError(
            f"Could not get latest price for {symbol}"
        )

    if data.get("symbol") != symbol:
        raise MarketDataError(f"Latest price symbol mismatch for {symbol}")
    return number(data["price"], "latest price")


# ============================================================
# MESSAGE FORMATTING
# ============================================================

def format_number(value):

    return (
        f"{value:,.10f}"
        .rstrip("0")
        .rstrip(".")
    )


def format_clock(milliseconds):

    dt = datetime.fromtimestamp(
        milliseconds / 1000,
        tz=LOCAL_TZ,
    )

    return dt.strftime("%I:%M %p")


def format_timestamp(dt):

    return dt.astimezone(
        LOCAL_TZ
    ).strftime("%H:%M:%S.%f")[:-3]


# ============================================================
# SIGNAL SETTINGS - ORIGINAL THRESHOLDS PRESERVED
# ============================================================

def get_signal(timeframe, rsi):

    settings = TIMEFRAMES[timeframe]

    if rsi <= settings["long"]:

        return (
            "long",
            "LONG <= 🟢",
        )

    if rsi >= settings["short"]:

        return (
            "short",
            "SHORT >= 🔴",
        )

    return None, None


# ============================================================
# UNIFIED MESSAGE DESIGN - LONG AND SHORT
# BOTH SIGNALS USE THE SAME TEMPLATE
# ============================================================

# ============================================================
# TELEGRAM API HELPER
# ============================================================

class TelegramRejected(RuntimeError):
    """Explicit Bot API rejection, not an ambiguous transport failure."""
    def __init__(self, code, retry_after=0):
        super().__init__(f"Telegram rejected request ({code})")
        self.code = code
        self.retry_after = retry_after


class TelegramReadError(requests.HTTPError):
    """Sanitized polling/webhook HTTP status; no response body or token."""
    def __init__(self, status, retry_after=0):
        super().__init__(f"Telegram read HTTP {status}")
        self.status = status
        self.retry_after = retry_after


def _telegram_post(url, payload, timeout):
    # Separate transport: no environment proxies/netrc, no redirects, TLS on.
    with requests.Session() as session:
        session.trust_env = False
        return session.post(url, json=payload, timeout=timeout,
                            allow_redirects=False, verify=True)


def telegram_api_request(method, payload=None, timeout=25):
    if method not in METHODS:
        raise ValueError("Unsupported Telegram API method")
    url = f"{TELEGRAM_API}{TELEGRAM_BOT_TOKEN}/{method}"
    # Never propagate raw URLs, response descriptions, or exception chains.
    failure = None
    try:
        response = _telegram_post(url, payload or {}, timeout)
    except requests.exceptions.ConnectTimeout:
        failure = requests.exceptions.ConnectTimeout("Telegram connect timeout")
    except requests.exceptions.SSLError:
        failure = requests.exceptions.SSLError("Telegram TLS verification failure")
    except requests.exceptions.RequestException:
        failure = requests.exceptions.RequestException("Telegram transport failure")
    if failure is not None:
        raise failure
    status = response.status_code
    try:
        body = response.json()
    except ValueError:
        body = None
    if method in ("sendMessage", "copyMessage", "copyMessages"):
        if isinstance(body, dict) and body.get("ok") is False:
            code = body.get("error_code")
            if type(code) is int and 400 <= code < 500 and 400 <= status < 500:
                params = body.get("parameters")
                delay = params.get("retry_after", 0) if isinstance(params, dict) else 0
                delay = delay if type(delay) is int and delay >= 0 else 0
                raise TelegramRejected(code, delay)
    if not 200 <= status < 300:
        if method in ("getWebhookInfo", "getUpdates"):
            delay = 0
            if status == 429:
                params = body.get("parameters") if isinstance(body, dict) else None
                delay = params.get("retry_after") if isinstance(params, dict) else None
                delay = delay if type(delay) is int and delay > 0 else 30
            raise TelegramReadError(status, delay)
        raise requests.HTTPError(f"Telegram HTTP {status}")
    if not isinstance(body, dict) or body.get("ok") is not True or "result" not in body:
        raise RuntimeError("Invalid or unsuccessful Telegram API response")
    return body["result"]


# ============================================================
# TELEGRAM RSI ALERTS
# PRIVATE CHAT + VIP CHANNEL
# ============================================================

def send_telegram_alert(
    symbol, timeframe, signal_label, direction, price, detected_at,
    volume_text, candle_time, *, rsi, candle_status, detected_monotonic,
    destinations=None, on_delivery=None, api=None,
):
    # signal_label remains in the interface for compatibility; approved display
    # is derived from direction and the unrounded RSI snapshot.
    api = telegram_api_request if api is None else api
    if destinations is None:
        destinations = [str(TELEGRAM_CHAT_ID), str(TELEGRAM_CHANNEL_ID)]
    destinations = list(dict.fromkeys(destinations))
    fields = dict(symbol=symbol, timeframe=timeframe, direction=direction,
                  rsi=rsi, price=price, detected_at=detected_at,
                  volume_text=volume_text, candle_time=candle_time, candle_status=candle_status)
    initial_text = build_message(**fields)
    sent_messages = []
    send_errors = []
    # Send both initial alerts before any edit; avoid delaying the second
    # destination just to populate acknowledgement fields in the first.
    for destination in destinations:
        # P15: never start a new destination request once shutdown begins.
        if session_stopping():
            send_errors.append(destination)
            _metrics.add("alert_shutdown_deferred")
            break
        role = "private" if destination == str(TELEGRAM_CHAT_ID) else "VIP"
        # Persist intent before crossing the network. If this save fails, do not send.
        if on_delivery:
            on_delivery(destination, "in_flight")
        if _freshness_policy is not None:
            try:
                _freshness_policy.check({**fields, "detected_monotonic": detected_monotonic}, SESSION_ID)
            except FreshnessError:
                # Intent was persisted but no transport began. Preserve pending safely.
                if on_delivery:
                    on_delivery(destination, "pending")
                raise
        # The durable intent save and freshness check can take time. Recheck
        # shutdown immediately before transport; no request has started yet.
        if session_stopping():
            if on_delivery:
                on_delivery(destination, "pending")
            send_errors.append(destination)
            _metrics.add("alert_shutdown_deferred")
            break
        _metrics.add("alert_attempt_" + role)
        try:
            result = api("sendMessage", {
                "chat_id": destination, "text": initial_text, "parse_mode": "HTML",
            })
            message_id = result["message_id"]
            if type(message_id) is not int or message_id <= 0:
                raise RuntimeError("Invalid Telegram message ID")
            acknowledged_mono = time.monotonic()
            acknowledged_at = datetime.now(LOCAL_TZ)
        except Exception as exc:
            send_errors.append(destination)
            confirmed = isinstance(exc, (TelegramRejected, requests.exceptions.ConnectTimeout, BotCooldownDeferred))
            status = "pending" if confirmed else "uncertain"
            _metrics.add("alert_" + status + "_" + role)
            retry_after = exc.retry_after if isinstance(exc, TelegramRejected) else exc.seconds if isinstance(exc, BotCooldownDeferred) else 0
            if on_delivery:
                on_delivery(destination, status, retry_after=retry_after)
            logging.error("P09 send outcome status=%s type=%s", status, type(exc).__name__)
            continue
        elapsed = None if detected_monotonic is None else acknowledged_mono - detected_monotonic
        _metrics.acknowledgement(role, elapsed)
        # Record the acknowledged ID BEFORE editing or proceeding to the next send.
        if on_delivery:
            on_delivery(destination, "acknowledged", message_id=message_id)
        timing = (acknowledged_at, elapsed if elapsed is not None and elapsed >= 0 else None)
        sent_messages.append((destination, message_id, *timing))
        logging.info("P09 Telegram acknowledgement destination=%s elapsed=%s",
                     "private" if destination == str(TELEGRAM_CHAT_ID) else "VIP", elapsed)
    for destination, message_id, acknowledged_at, elapsed in sent_messages:
        if session_stopping():
            _metrics.add("alert_edit_shutdown_deferred")
            continue
        try:
            api("editMessageText", {
                "chat_id": destination, "message_id": message_id,
                "text": build_message(**fields, sent_at=acknowledged_at, delay_seconds=elapsed),
                "parse_mode": "HTML",
            })
        except Exception as exc:
            _metrics.add("alert_edit_failed")
            # Message already exists. Never send it again just because its edit failed.
            logging.error("P08 timing edit failed destination=%s type=%s",
                          "private" if destination == str(TELEGRAM_CHAT_ID) else "VIP", type(exc).__name__)
    if send_errors:
        raise RuntimeError("RSI alert not acknowledged by all destinations")


# ============================================================
# TELEGRAM WEBHOOK CHECK
# ============================================================

def check_telegram_webhook():

    result = telegram_api_request(
        "getWebhookInfo"
    )

    if not isinstance(result, dict) or not isinstance(result.get("url"), str):
        raise ValueError("Invalid Telegram webhook status")
    webhook_url = result["url"]

    if webhook_url:

        logging.error(
            "Telegram Webhook is active. "
            "getUpdates cannot run simultaneously. "
            "Webhook was NOT deleted or modified."
        )

        return False

    logging.info(
        "Telegram Webhook check passed. "
        "Long polling can be used."
    )

    return True


# ============================================================
# TELEGRAM PRIVATE MESSAGE FORWARDING
# ============================================================

def process_telegram_updates(updates, publisher):
    global _telegram_update_offset
    if _telegram_stop_event.is_set():
        return
    next_offset = publisher.ingest(updates)
    if next_offset is not None:
        _telegram_update_offset = max(_telegram_update_offset or 0, next_offset)


def receiver_read_outcome(exc):
    if isinstance(exc, TelegramReadError):
        if exc.status == 429:
            return ReceiverOutcome('retry', 'read_rate_limit', exc.retry_after)
        if 500 <= exc.status < 600:
            return ReceiverOutcome('retry', 'read_server_error')
        reason = {401: 'read_auth_rejected', 403: 'read_forbidden',
                  409: 'read_conflict'}.get(exc.status, 'read_http_rejected')
        return ReceiverOutcome('fatal', reason)
    if isinstance(exc, requests.exceptions.SSLError):
        return ReceiverOutcome('fatal', 'read_tls_failure')
    if isinstance(exc, requests.HTTPError):
        return ReceiverOutcome('fatal', 'unclassified_http_error')
    if isinstance(exc, requests.RequestException):
        return ReceiverOutcome('retry', 'read_transport_error')
    return ReceiverOutcome('fatal', 'invalid_read_response')


def telegram_receiver(*, publisher=None, heartbeat=lambda: None, healthy=lambda: None, fenced_receiver=None):
    global _telegram_update_offset
    # Production passes one already verified publisher across worker restarts.
    # The offset is reset only at session start, never on a supervised restart.
    if publisher is None:
        _telegram_update_offset = None
        try:
            publisher = _session_publisher or ManualPublisher(
                MANUAL_STATE_FILE, TELEGRAM_ALLOWED_USER_ID, TELEGRAM_CHANNEL_ID,
                telegram_api_request, TelegramRejected, metrics=_metrics)
        except Exception as exc:
            logging.error("P11 manual state unavailable type=%s", type(exc).__name__)
            return ReceiverOutcome('fatal', 'publisher_initialization_failed')

    def verify_checkpoint():
        if publisher.checkpoint is not None:
            publisher.checkpoint.verify()

    def local_failure(exc):
        logging.error("P11 manual processing stopped type=%s", type(exc).__name__)
        if publisher.checkpoint is not None and publisher.checkpoint.failed:
            request_session_stop()
        return ReceiverOutcome('fatal', 'manual_processing_failed')

    if _telegram_stop_event.is_set():
        return ReceiverOutcome('stopped')
    try:
        heartbeat()
        verify_checkpoint()
    except Exception as exc:
        return local_failure(exc)
    if _telegram_stop_event.is_set():
        return ReceiverOutcome('stopped')
    try:
        if not (fenced_receiver.check_webhook() if fenced_receiver is not None else check_telegram_webhook()):
            return ReceiverOutcome('fatal', 'active_webhook')
    except Exception as exc:
        _metrics.add("webhook_errors")
        logging.warning("P11 webhook check failed type=%s", type(exc).__name__)
        return receiver_read_outcome(exc)
    while not _telegram_stop_event.is_set():
        try:
            heartbeat()
            verify_checkpoint()  # before an offset can acknowledge previous updates
            payload = {"timeout": publisher.poll_timeout(), "allowed_updates": ["message"]}
            if _telegram_update_offset is not None:
                payload["offset"] = _telegram_update_offset
        except Exception as exc:
            return local_failure(exc)
        if _telegram_stop_event.is_set():
            break
        try:
            updates = (fenced_receiver.poll(publisher) if fenced_receiver is not None
                       else telegram_api_request("getUpdates", payload, timeout=35))
        except Exception as exc:
            _metrics.add("poll_errors")
            logging.warning("P11 polling failed type=%s", type(exc).__name__)
            outcome = receiver_read_outcome(exc)
            # Previously committed pending work may progress on a temporary read
            # outage, but not during a server cooldown or a critical conflict.
            if (outcome.kind == 'retry' and outcome.reason != 'read_rate_limit'
                    and not _telegram_stop_event.is_set()):
                try:
                    heartbeat()
                    publisher.run_one()
                except Exception as publish_exc:
                    return local_failure(publish_exc)
            return outcome
        if _telegram_stop_event.is_set():
            break
        try:
            heartbeat()
            if not isinstance(updates, list):
                raise ValueError("Invalid Telegram update list")
            if updates and fenced_receiver is None:
                process_telegram_updates(updates, publisher)
            if not _telegram_stop_event.is_set():
                publisher.run_one()
            healthy()  # reset failure streak only after a full, valid iteration
        except Exception as exc:
            return local_failure(exc)
    logging.info("Telegram private message receiver stopped.")
    return ReceiverOutcome('stopped')


def start_telegram_receiver(*, fenced_receiver=None):
    global _active_receiver, _telegram_update_offset
    with _receiver_start_lock:
        if _active_receiver is not None and _active_receiver.is_alive():
            raise ReceiverFailure("Manual receiver already running")
        _telegram_update_offset = None
        if _session_publisher is not None:
            publisher = _session_publisher
            receiver_thread = ReceiverSupervisor(
                lambda heartbeat, healthy: telegram_receiver(
                    publisher=publisher, heartbeat=heartbeat, healthy=healthy,
                    **({"fenced_receiver": fenced_receiver} if fenced_receiver is not None else {})),
                _telegram_stop_event, request_session_stop, _metrics.add)
        else:
            # Compatibility for isolated direct helper callers; main always
            # installs the verified publisher and uses the supervised path.
            def run_receiver():
                try:
                    telegram_receiver()
                finally:
                    if not _telegram_stop_event.is_set():
                        _metrics.add("receiver_unexpected_exit")
            receiver_thread = threading.Thread(target=run_receiver,
                                               name="TelegramPrivateReceiver", daemon=True)
        receiver_thread.start()
        _active_receiver = receiver_thread
    logging.info("Telegram receiver thread started.")
    return receiver_thread


# ============================================================
# BINGX SCAN CYCLE
# ============================================================

def observation_volume(symbol, ticker_map, ticker_requested_mono):
    ticker = ticker_map.get(symbol, {})
    quote_volume = ticker.get("quoteVolume_decimal", ticker.get("quoteVolume"))
    local_age = None if ticker_requested_mono is None else time.monotonic() - ticker_requested_mono
    close_ms = ticker.get("quoteVolume_close_ms")
    source_age = None if close_ms is None else (time.time_ns() // 1_000_000 - close_ms) / 1000
    age = max(local_age, source_age) if local_age is not None and source_age is not None and local_age >= 0 and source_age >= 0 else None
    return format_volume_snapshot(quote_volume, age)


def durable_snapshot(item, ticker_map, ticker_requested_mono):
    price = number(item.get("signal_price"), "signal snapshot price")
    return dict(symbol=item["symbol"], timeframe=item["timeframe"], rsi=item["rsi"],
                detected_at=item["detected_at"].isoformat(), detected_monotonic=item["detected_monotonic"],
                signal_price=str(item.get("signal_price_decimal", price)), candle_time=item["candle_time"],
                candle_status=item.get("candle_status", "Unknown"),
                volume_text=observation_volume(item["symbol"], ticker_map, ticker_requested_mono))


def process_scan_result(state, item, ticker_map, ticker_requested_mono=None, *, alert_api=None, _atomic_fifo_completion=False):
    """Single-writer active-zone deduplication, with independent destination receipts."""
    # Internal opt-in: the sole dispatch writer must immediately commit the
    # terminal state together with removal of this exact durable FIFO head.
    if type(_atomic_fifo_completion) is not bool or (_atomic_fifo_completion and
            (_signal_outbox is None or _signal_outbox.checkpoint is not _alert_checkpoint
             or alert_api is None or _freshness_policy is None)):
        raise OutboxError("Atomic terminal completion requires guarded durable dispatch")

    def save_terminal():
        if not _atomic_fifo_completion:
            save_state(state)

    if OUTBOX_KEY in state:
        raise OutboxError("Durable queue must be managed by the session coordinator")
    symbol, timeframe = item["symbol"], item["timeframe"]
    if timeframe not in TIMEFRAMES or symbol.upper() == "RATS-USDT":
        return "excluded_by_policy"
    state_key = f"{symbol}|{timeframe}"
    if state_key in state.get("signal_quarantine", {}).get("blocked", {}):
        raise OutboxError("Quarantined pair cannot be dispatched without review")
    zones = state["zones"]
    records = state.setdefault("deliveries", {})
    direction, signal_label = get_signal(timeframe, item["rsi"])
    _metrics.add("signal_matches" if direction is not None else "neutral_observations")
    record = records.get(state_key)
    # A record can expire after session preflight. Check unresolved evidence
    # before any zone transition, destination changes, or retirement.
    if record is not None and _freshness_policy is not None and any(
            entry["status"] in ("pending", "in_flight", "uncertain")
            for entry in record["destinations"].values()):
        _freshness_policy.check(record["snapshot"], record["session"])
    if direction is None:
        if state_key in zones or record is not None:
            if record is not None:
                logging.info("P09 zone ended %s; outstanding destinations retired: %s", state_key,
                             list(e["status"] for e in record["destinations"].values()))
            zones.pop(state_key, None)
            records.pop(state_key, None)
            save_terminal()
            return "rearmed"
        return "neutral"
    # Old completed zones are backward compatible. Opposite-zone transition
    # starts a new episode even if the intervening episode was not fully sent.
    if record is None and zones.get(state_key) == direction:
        return "duplicate_suppressed"
    if record is not None and record["direction"] != direction:
        logging.info("P09 zone reversed %s; previous destinations retired: %s", state_key,
                     list(e["status"] for e in record["destinations"].values()))
        records.pop(state_key)
        record = None
    zones.pop(state_key, None)
    if record is None:
        try:
            price = number(item.get("signal_price"), "signal snapshot price")
            price = item.get("signal_price_decimal", price)
            fields = dict(symbol=symbol, timeframe=timeframe, signal_label=signal_label,
                          direction=direction.upper(), price=price, detected_at=item["detected_at"],
                          volume_text=(item["volume_text"] if "volume_text" in item else
                                       observation_volume(symbol, ticker_map, ticker_requested_mono)), candle_time=item["candle_time"],
                          rsi=item["rsi"], candle_status=item.get("candle_status", "Unknown"),
                          detected_monotonic=item["detected_monotonic"])
            destinations = list(dict.fromkeys([str(TELEGRAM_CHAT_ID), str(TELEGRAM_CHANNEL_ID)]))
            record = new_record(direction, fields, destinations)
            records[state_key] = record
            _metrics.add("new_alert_episodes")
        except Exception as exc:
            logging.error("P09 invalid alert %s %s: %s", symbol, timeframe, type(exc).__name__)
            return "send_failed"
    else:
        fields = restore_fields(record)
    # Do not send stored alerts to a destination removed from configuration.
    configured = list(dict.fromkeys([str(TELEGRAM_CHAT_ID), str(TELEGRAM_CHANNEL_ID)]))
    entries = record["destinations"]
    for old in list(entries):
        if old not in configured:
            del entries[old]
    for dest in configured:
        entries.setdefault(dest, {"status": "pending"})
    if all(entries[d]["status"] == "acknowledged" for d in configured):
        zones[state_key] = direction
        records.pop(state_key)
        save_terminal()
        return "duplicate_suppressed"
    targets = [d for d in configured if entries[d]["status"] == "pending"
               and entries[d].get("retry_not_before", 0) <= time.time()]
    if not targets:
        return "delivery_uncertain" if any(e["status"] in ("uncertain", "in_flight") for e in entries.values()) else "retry_deferred"

    def update(destination, status, *, message_id=None, retry_after=0):
        if status == "in_flight" and _freshness_policy is not None:
            _freshness_policy.check(record["snapshot"], record["session"])
        entry = {"status": status}
        if message_id is not None:
            entry["message_id"] = message_id
        if retry_after:
            entry["retry_not_before"] = time.time() + retry_after
        previous = entries[destination]
        entries[destination] = entry
        try:
            save_state(state)
        except Exception:
            if status == "in_flight":
                # No network request has started: safe to try again later.
                entries[destination] = previous
            raise

    try:
        send_telegram_alert(**fields, destinations=targets, on_delivery=update,
                            **({"api": alert_api} if alert_api is not None else {}))
    except FreshnessError:
        raise
    except Exception as exc:
        # A local save error or unexpected interruption leaves in_flight blocked.
        # Keep any receipts already obtained in memory and save again at cycle end.
        logging.error("P09 alert incomplete %s %s: %s", symbol, timeframe, type(exc).__name__)
        if any(e["status"] == "acknowledged" for e in entries.values()):
            return "partial_delivery"
        if any(e["status"] in ("uncertain", "in_flight") for e in entries.values()):
            return "delivery_uncertain"
        return "send_failed"
    # Successful return alone is not enough: require recorded receipts.
    if any(entries[d]["status"] != "acknowledged" for d in targets):
        logging.error("P09 send returned without recorded acknowledgements")
        return "send_failed"
    if all(entries[d]["status"] == "acknowledged" for d in configured):
        zones[state_key] = direction
        records.pop(state_key)
        save_terminal()
        return "sent"
    return "partial_delivery"


def scan_cycle(state, *, priority=(), deadline=None, alert_api=None, isolate_stale=False, pressure_limit=None, journal_admit=None, journal_prepare=None, atomic_fifo_completion=False):

    cycle_started = time.monotonic()

    if session_stopping():
        raise RuntimeError("Session stopping")

    # Direct legacy helpers without a session guard retain their test/tool path.
    # Production main always installs the durable coordinator under its lock.
    outbox = _signal_outbox
    if type(atomic_fifo_completion) is not bool or (atomic_fifo_completion and
            (outbox is None or outbox.checkpoint is not _alert_checkpoint or alert_api is None
             or _freshness_policy is None or journal_prepare is None or journal_admit is None)):
        raise OutboxError("Atomic FIFO completion requires guarded durable dispatch")
    if outbox is None and OUTBOX_KEY in state:
        raise OutboxError("Durable outbox requires the verified session coordinator")
    if isolate_stale:
        if outbox is None or alert_api is None or _freshness_policy is None:
            raise OutboxError("Quarantine requires explicit guarded durable runtime")
        from recovery_closure import stale_records, quarantine_entry
        if stale_records(state,_freshness_policy):
            save_state(state)
    elif state.get("signal_quarantine"):
        raise OutboxError("Quarantine requires explicit review or isolated runtime")
    if journal_prepare is not None and (journal_admit is None or not callable(journal_prepare)):
        raise OutboxError("Replay protection requires journal admission")
    if journal_admit is not None and (pressure_limit is None or not callable(journal_admit)):
        raise OutboxError("Journal pressure requires queue admission")
    if pressure_limit is not None:
        from signal_outbox import MAX_ITEMS
        if (outbox is None or alert_api is None or type(pressure_limit) is not int
                or not 1 <= pressure_limit <= MAX_ITEMS):
            raise OutboxError("Backpressure requires guarded outbox and bounded capacity")

    def admit(inflight):
        try:
            depth = outbox.depth()
            _metrics.observe_pressure(depth, inflight)
            if depth + inflight >= pressure_limit:
                _metrics.add("outbox_pressure_deferrals")
                return False
            if journal_admit is not None and not journal_admit(depth+inflight+1):
                _metrics.add("journal_pressure_deferrals")
                return False
            _metrics.observe_pressure(depth, inflight+1)
            return True
        except Exception:
            request_session_stop()
            raise

    futures = []
    def dispatch(snapshot, entry_id=None, entry_session=None, serialized_entry=None):
        if session_stopping() or (deadline is not None and time.monotonic() >= deadline):
            return "shutdown_deferred"
        try:
            if outbox is not None and outbox.failed:
                raise OutboxError("Outbox failed; no further dispatch")
            if entry_id is not None and isolate_stale:
                # Fetch the exact immutable serialized FIFO head, not restored fields.
                head=serialized_entry
                if head is None or head['id']!=entry_id:
                    raise OutboxError("Quarantine FIFO head mismatch")
                if quarantine_entry(state,head,_freshness_policy):
                    outbox.complete(entry_id,state)
                    _metrics.add("outbox_quarantined")
                    return "quarantined"
            if entry_id is not None and _freshness_policy is not None:
                _freshness_policy.check(snapshot, entry_session)
            api_args = {"alert_api": alert_api} if alert_api is not None else {}
            if atomic_fifo_completion and entry_id is not None:
                api_args["_atomic_fifo_completion"] = True
            result = process_scan_result(state, snapshot, {}, None, **api_args) if entry_id is not None else process_scan_result(state, snapshot, ticker_map, ticker_requested_mono, **api_args)
            if entry_id is not None:
                if outbox.failed:
                    raise OutboxError("Outbox commit failed")
                incomplete = ("partial_delivery", "send_failed", "delivery_uncertain", "retry_deferred")
                if result not in ("sent", "neutral", "rearmed", "duplicate_suppressed", *incomplete):
                    raise OutboxError("Unexpected durable dispatch outcome")
                if result in incomplete:
                    state_key = f'{snapshot["symbol"]}|{snapshot["timeframe"]}'
                    if state_key not in state.get("deliveries", {}):
                        # A failed snapshot construction must not silently consume an
                        # accepted observation without an accountable delivery record.
                        raise OutboxError("Incomplete dispatch lacks delivery state")
                    if session_stopping():
                        save_state(state)  # preserve current receipts but leave FIFO head for replay
                        return "shutdown_deferred"
                outbox.complete(entry_id, state)
                _metrics.add("outbox_completed")
            return result
        except Exception:
            if outbox is not None:
                _metrics.add("outbox_failures")
                request_session_stop()
            raise

    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="alert-dispatch") as delivery:
        def submit_entry(entry):
            snapshot = restore_observation(entry)
            pair = (snapshot["symbol"], snapshot["timeframe"])
            futures.append((pair, delivery.submit(dispatch, snapshot, entry["id"], entry["session"], entry)))

        if outbox is not None:
            # Replay in FIFO order even if the market endpoint is unavailable.
            pending = outbox.pending()
            if journal_prepare is not None:
                try:
                    journal_prepare(len(pending))
                except Exception:
                    request_session_stop()
                    raise
            _metrics.add("outbox_replay_scheduled", len(pending))
            for entry in pending:
                submit_entry(entry)

        logging.info(
            "Loading active BingX USDT perpetual contracts..."
        )

        symbols = get_active_usdt_contracts()

        logging.info(
            "Found %s active USDT contracts",
            len(symbols),
        )

        logging.info(
            "Loading 24h ticker information..."
        )

        ticker_requested_mono = time.monotonic()
        try:
            ticker_map = get_24h_ticker_map()
        except Exception as exc:
            _metrics.add("ticker_errors")
            logging.warning("Ticker snapshot unavailable: %s; using N/A", type(exc).__name__)
            ticker_map = {}

        def enqueue(item):
            snapshot = dict(item)
            snapshot.setdefault("detected_at", datetime.now(LOCAL_TZ))
            snapshot.setdefault("detected_monotonic", time.monotonic())
            pair = (snapshot["symbol"], snapshot["timeframe"])
            if outbox is None:
                futures.append((pair, delivery.submit(dispatch, snapshot)))
            elif snapshot["timeframe"] in TIMEFRAMES and snapshot["symbol"].upper() != "RATS-USDT":
                try:
                    entry = outbox.enqueue(durable_snapshot(snapshot, ticker_map, ticker_requested_mono))
                    _metrics.add("outbox_accepted")
                    submit_entry(entry)
                except Exception:
                    _metrics.add("outbox_failures")
                    request_session_stop()
                    raise

        report = scan_pairs(
            symbols, TIMEFRAMES, scan_one_timeframe, priority=priority,
            max_workers=MAX_WORKERS, deadline=deadline,
            cooldown_remaining=lambda: _bingx_client.snapshot()["cooldown_remaining_seconds"],
            on_result=enqueue, stop_requested=session_stopping,
            **({"admit": admit} if pressure_limit is not None else {}),
        )
        logging.info("P06 coverage: validated %s/%s (%.2f%%); missing %s; "
                     "attempted pairs %s; pair attempts %s; first-pass successes %s; recovered %s; unattempted %s; "
                     "scan %.2fs; stop=%s",
                     len(report.results), len(report.expected), report.coverage, len(report.missing),
                     len(report.attempts), sum(report.attempts.values()), report.first_pass_successes, report.recovered,
                     len(report.unattempted), report.elapsed_seconds, report.stop_reason or "none")
        for symbol, timeframe in report.missing:
            failure = report.failures.get((symbol, timeframe))
            logging.warning("P06 incomplete scan: %s %s: %s", symbol, timeframe,
                            failure.reason if failure else "not scheduled (cycle stopped)")
        counts = Counter()
        deferred = []
        for pair, future in futures:
            try:
                outcome = future.result()
                counts[outcome] += 1
                if outcome in ("shutdown_deferred", "partial_delivery", "send_failed") and session_stopping():
                    deferred.append(pair)
                elif outcome == "shutdown_deferred":
                    deferred.append(pair)
            except Exception as exc:
                deferred.append(pair)
                counts["worker_error"] += 1
                logging.error("P07 unexpected dispatch worker error: %s", type(exc).__name__)
        report.dispatch_counts = dict(counts)
        if outbox is not None and counts["worker_error"]:
            raise OutboxError("Durable dispatch worker failed; explicit recovery required")
    report.dispatch_deferred = tuple(deferred)
    state["scan_priority"] = [list(pair) for pair in report.next_priority]
    save_state(state)
    if outbox is not None:
        _metrics.observe_outbox_depth(len(outbox.pending()))
    logging.info("P07 dispatch outcomes: %s", report.dispatch_counts)

    logging.info("P05 cumulative API metrics: %s", _bingx_client.snapshot())
    logging.info(
        "Scan cycle ended. State saved. Total cycle %.2fs; see P06 coverage above.",
        time.monotonic() - cycle_started,
    )
    _metrics.cycle(report, time.monotonic() - cycle_started)
    return report


# ============================================================
# MAIN
# ============================================================

def session_stopping():
    return _session_stop_event.is_set() or (_session_deadline is not None and time.monotonic() >= _session_deadline)


def main():
    global _alert_checkpoint, _session_publisher, _signal_outbox, _freshness_policy

    try:
        run_minutes = int(os.getenv("RUN_MINUTES", "345"))
        pause_seconds = float(os.getenv("CYCLE_PAUSE_SECONDS", "1"))
    except ValueError:
        raise ValueError("Invalid runtime configuration") from None
    validate_config(TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, TELEGRAM_CHANNEL_ID,
                    TELEGRAM_ALLOWED_USER_ID, run_minutes, pause_seconds)

    # No scanner, polling or delivery may begin until both durable histories
    # are verified. First initialization is a separate explicitly authorized
    # state operation (session_state.initialize / manual bootstrap workflow).
    if STATE_FILE.parent.resolve() != MANUAL_STATE_FILE.parent.resolve():
        raise StateRecoveryError("Both checkpoints must share the session workspace")
    with session_lock(STATE_FILE.parent / ".scanner-session.lock"):
        # Cloud execution is permitted only from this run's exact verified
        # handoff. Local direct use retains its existing strict checkpoint gate.
        cloud_context = None
        if os.getenv("GITHUB_ACTIONS") == "true" or os.getenv("SCANNER_CLOUD_HANDOFF") == "true":
            from cloud_continuity import Context, begin_scanner, mark_scanner_complete
            from session_state import key_from_env
            cloud_context = Context.from_env(os.environ)
            cloud_key = key_from_env(os.getenv("STATE_ENCRYPTION_KEY"))
            begin_scanner(STATE_FILE.parent, cloud_key, cloud_context)
        try:
            _alert_checkpoint = SessionCheckpoint(STATE_FILE)
            manual_checkpoint = SessionCheckpoint(MANUAL_STATE_FILE)
            state = load_state()
            if "manual" in state:
                raise StateRecoveryError("Unexpected manual data in alert checkpoint")
            _signal_outbox = DurableOutbox(_alert_checkpoint, state)
            _freshness_policy = FreshnessPolicy()
            _freshness_policy.preflight(_signal_outbox.pending(), state)
            _run_session(run_minutes, pause_seconds, state, manual_checkpoint)
            if cloud_context is not None:
                mark_scanner_complete(STATE_FILE.parent, cloud_key, cloud_context)
        finally:
            _freshness_policy = None
            _signal_outbox = None
            _alert_checkpoint = None
            _session_publisher = None


def _run_session(run_minutes, pause_seconds, state, manual_checkpoint, *, fenced_runtime=None, max_cycles=None):
    global _session_deadline, _metrics, _session_publisher
    if fenced_runtime is not None:
        # Explicit isolated harness only; main never enables this path.
        if (_alert_checkpoint is not fenced_runtime.session.alert
                or manual_checkpoint is not fenced_runtime.session.manual
                or _signal_outbox is None or _signal_outbox.checkpoint is not _alert_checkpoint
                or _freshness_policy is None or type(max_cycles) is not int or not 1<=max_cycles<=100):
            raise ValueError("Isolated runtime requires mirrored guards and bounded cycles")
        fenced_runtime.bind_freshness(_freshness_policy)
        if getattr(fenced_runtime,"protect_journal",False):
            fenced_runtime.prepare_replay(_signal_outbox.depth())
        if not getattr(fenced_runtime,"isolate_stale",False):
            _freshness_policy.preflight(_signal_outbox.pending(), state)
    elif max_cycles is not None:
        raise ValueError("Cycle limit reserved for isolated runtime")
    run_seconds = max(
        60,
        run_minutes * 60,
    )

    stop_at = (
        time.monotonic() + run_seconds
    )

    _metrics = SessionMetrics()
    _session_deadline = stop_at
    session_started = time.monotonic()
    _session_publisher = ManualPublisher(MANUAL_STATE_FILE, TELEGRAM_ALLOWED_USER_ID,
                                         TELEGRAM_CHANNEL_ID, (fenced_runtime.manual_api if fenced_runtime is not None else telegram_api_request), TelegramRejected,
                                         metrics=_metrics, checkpoint=manual_checkpoint,
                                         stop_requested=_telegram_stop_event.is_set)

    logging.info(
        "Starting BingX scanner and Telegram receiver. "
        "Run duration: %s minutes. "
        "Pause between scans: %s seconds.",
        run_minutes,
        pause_seconds,
    )

    receiver_thread = start_telegram_receiver(**({"fenced_receiver": fenced_runtime.receiver} if fenced_runtime is not None else {}))

    cycle_number = 0
    outbox_failure = None
    priority = tuple(tuple(pair) for pair in state.get("scan_priority", []))
    outage_streak = 0
    loop_completed = False

    try:
        while not _session_stop_event.is_set() and time.monotonic() < stop_at:

            cycle_number += 1
            _metrics.add("cycles_started")
            cycle_started = time.monotonic()

            logging.info(
                "========== SCAN CYCLE %s ==========",
                cycle_number,
            )

            try:

                report = scan_cycle(state, priority=priority, deadline=stop_at,
                                    **({"alert_api": fenced_runtime.alert_api, **({"isolate_stale": True} if getattr(fenced_runtime,"isolate_stale",False) else {}), **({"pressure_limit": fenced_runtime.pressure_limit} if getattr(fenced_runtime,"pressure_limit",None) is not None else {}), **({"journal_admit": fenced_runtime.journal_admit} if getattr(fenced_runtime,"journal_reserve",None) is not None else {}), **({"journal_prepare": fenced_runtime.prepare_replay} if getattr(fenced_runtime,"protect_journal",False) else {}), **({"atomic_fifo_completion": True} if getattr(fenced_runtime,"atomic_fifo_completion",False) else {})} if fenced_runtime is not None else {}))
                priority = report.next_priority
                if report.stop_reason in ("shared_cooldown", "systemic_failures") or not report.results:
                    outage_streak += 1
                else:
                    outage_streak = 0

            except Exception as exc:

                outage_streak += 1
                _metrics.add("cycle_errors")
                logging.error("Scan cycle %s failed; scanner will retry. type=%s", cycle_number, type(exc).__name__)
                if fenced_runtime is not None:
                    request_session_stop()
                    outbox_failure = exc
                elif _signal_outbox is not None and _session_stop_event.is_set():
                    outbox_failure = exc

            elapsed = (
                time.monotonic() - cycle_started
            )

            remaining = (
                stop_at - time.monotonic()
            )

            if remaining <= 0 or (max_cycles is not None and cycle_number >= max_cycles):
                break

            cooldown = _bingx_client.snapshot()["cooldown_remaining_seconds"]
            sleep_for = next_cycle_delay(pause_seconds, outage_streak, cooldown, remaining)

            logging.info(
                "Cycle %s took %.1f seconds. "
                "Next full pass starts after %.1f second(s).",
                cycle_number,
                elapsed,
                sleep_for,
            )

            if sleep_for:
                _session_stop_event.wait(sleep_for)
        loop_completed = True

    finally:
        _telegram_stop_event.set()
        receiver_thread.join(timeout=100)
        if receiver_thread.is_alive():
            raise RuntimeError("Manual receiver did not stop; refusing clean handoff")
        # An interrupted atomic completion can leave the worker's in-memory
        # zone ahead of the durable FIFO. Never publish that tentative state
        # in cleanup; the authenticated checkpoint remains the recovery basis.
        if getattr(fenced_runtime,"atomic_fifo_completion",False) and (outbox_failure is not None or not loop_completed):
            raise OutboxError("Atomic FIFO completion stopped; explicit recovery required") from outbox_failure
        _, _, manual_repair = manual_checkpoint.verify()
        if manual_repair:
            raise StateRecoveryError("Manual primary requires recovery; refusing clean handoff")
        save_state(state)
        if outbox_failure is not None:
            raise OutboxError("Durable dispatch stopped; explicit recovery required") from outbox_failure
        if isinstance(receiver_thread, ReceiverSupervisor) and receiver_thread.failure is not None:
            # Preserve local state for operator recovery, but fail the workflow:
            # a stopped receiver is not a clean handoff or successful session.
            raise ReceiverFailure("Manual receiver supervision failed; explicit recovery required")
        logging.info("Scanner session finished; local state saved and receiver stopped.")
        if fenced_runtime is None:
            publish_session_report(time.monotonic() - session_started)
        else:
            # Admin notification lacks logical identity; no unguarded fallback.
            logging.info("Isolated session report: %s", json.dumps(_metrics.snapshot(_bingx_client.snapshot(), time.monotonic()-session_started), sort_keys=True, allow_nan=False))


def publish_session_report(elapsed):
    """Administrative summary after safe local save. Never publish to VIP."""
    try:
        report = _metrics.snapshot(_bingx_client.snapshot(), elapsed)
        logging.info("P14 session report %s", json.dumps(report, sort_keys=True, allow_nan=False))
        if os.getenv("PRIVATE_SESSION_REPORT", "1") == "1":
            result = telegram_api_request("sendMessage", {"chat_id": TELEGRAM_CHAT_ID, "text": private_summary(report)}, timeout=(3, 8))
            if not isinstance(result, dict) or type(result.get("message_id")) is not int or result["message_id"] <= 0:
                raise RuntimeError("Invalid administrative report receipt")
            logging.info("P14 private administrative report acknowledged")
    except Exception as exc:
        logging.warning("P14 administrative report failed type=%s", type(exc).__name__)


def request_session_stop(signum=None, frame=None):
    _session_stop_event.set()
    _telegram_stop_event.set()


if __name__ == "__main__":

    try:
        signal.signal(signal.SIGTERM, request_session_stop)
        signal.signal(signal.SIGINT, request_session_stop)
        main()
    except Exception as exc:
        logging.error("Scanner stopped: %s", type(exc).__name__)
        raise SystemExit(1) from None
