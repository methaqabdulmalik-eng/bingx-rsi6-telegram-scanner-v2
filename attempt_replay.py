"""Synthetic event reducer for a future authenticated PostgreSQL adapter.

No database or transport, no live authorization. Events must be authenticated
by the outer ledger; the trusted verifier must validate exact durable transport
evidence. Never infer rejection from an exception or from absence of an ACK.
The state is derived only by replay, not loaded from untrusted state objects.
"""
from dataclasses import dataclass, replace
import hashlib
import hmac
import json
from attempt_policy import Attempt, transition

LIMIT = 2**63 - 1
MAX_RETRY_MS = 24 * 60 * 60 * 1000  # synthetic bound; not production policy
OUTCOMES = {'ack', 'unknown', 'confirmed_rejection'}
KINDS = OUTCOMES | {'intent', 'expose', 'cancel_before_exposure'}


def _need(ok, msg):
    if not ok:
        raise ValueError(msg)


def _int(n, lo=0, hi=LIMIT):
    return type(n) is int and lo <= n <= hi


def _hex(s):
    return type(s) is str and len(s) == 64 and all(c in '0123456789abcdef' for c in s)


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                    ensure_ascii=True, allow_nan=False).encode()).hexdigest()


@dataclass(frozen=True)
class Destination:
    chat: str
    payload_sha: str
    attempt: Attempt = Attempt()
    generation: int = 0
    operation: str | None = None


@dataclass(frozen=True)
class State:
    scope: str
    episode: str
    epoch: int
    owner: str
    expiry_ms: int
    clock_ms: int
    destinations: tuple[Destination, ...]


def initialize(scope, episode, epoch, owner, expiry_ms, clock_ms, payloads):
    """Start a reviewed synthetic episode with exactly two frozen payloads."""
    _need(type(scope) is str and 0 < len(scope) <= 128 and _hex(episode), 'invalid episode')
    _need(_int(epoch, 1) and _hex(owner) and _int(clock_ms) and
          _int(expiry_ms, clock_ms + 1), 'invalid owner lease')
    _need(type(payloads) is dict and len(payloads) == 2 and all(
          type(k) is str and 0 < len(k) <= 32 and _hex(v) for k, v in payloads.items()),
          'two unique frozen destinations required')
    return State(scope, episode, epoch, owner, expiry_ms, clock_ms,
                 tuple(Destination(k, v) for k, v in sorted(payloads.items())))


def operation_id(state, destination, generation):
    return _digest(['F.7c.1b.3b-attempt-v1', state.scope, state.episode,
                    destination.chat, destination.payload_sha, generation])


def apply(state, event, *, verify_evidence):
    """Replay one exact event; return a new state or fail without mutation.

    verify_evidence(event) must be an independently trusted evidence verifier,
    including provider response classification and exact operation binding.
    A valid hash alone is not proof of rejection or delivery. The outer ledger
    must obtain event time from PostgreSQL, authenticate events and check owner
    lease again immediately before committing. No release or takeover here.
    """
    _need(isinstance(state, State) and callable(verify_evidence), 'trusted replay context required')
    _need(type(event) is dict, 'invalid event')
    common = {'kind','scope','episode','epoch','owner','at','destination','operation','generation','payload_sha'}
    kind = event.get('kind')
    _need(type(kind) is str and kind in KINDS, 'unsupported event')
    extra = {'evidence'} if kind in OUTCOMES else set()
    if kind == 'ack': extra |= {'message_id'}
    if kind == 'confirmed_rejection': extra |= {'retry_after_ms'}
    _need(set(event) == common | extra, 'event fields mismatch')
    _need(event['scope'] == state.scope and event['episode'] == state.episode and
          _int(event['epoch'], 1) and event['epoch'] == state.epoch and
          _hex(event['owner']) and hmac.compare_digest(event['owner'], state.owner), 'wrong owner or episode')
    now = event['at']
    _need(_int(now, state.clock_ms) and now < state.expiry_ms, 'expired or regressed provider clock')
    matches = [d for d in state.destinations if d.chat == event['destination']]
    _need(len(matches) == 1, 'unknown destination')
    dest = matches[0]
    gen = dest.generation + 1 if kind == 'intent' else dest.generation
    _need(_int(event['generation'], 1) and event['generation'] == gen and
          event['payload_sha'] == dest.payload_sha and
          event['operation'] == operation_id(state, dest, gen), 'operation binding mismatch')
    if kind != 'intent':
        _need(dest.operation == event['operation'], 'operation is not current')
    args = {}
    if kind == 'ack':
        _need(_int(event['message_id'], 1), 'invalid receipt')
        args['message_id'] = event['message_id']
    if kind == 'confirmed_rejection':
        _need(_int(event['retry_after_ms'], 0, MAX_RETRY_MS) and
              now + event['retry_after_ms'] <= LIMIT, 'invalid retry bound')
        args['retry_after_ms'] = event['retry_after_ms']
    new_attempt = transition(dest.attempt, kind, now, **args)
    if kind in OUTCOMES:
        _need(_hex(event['evidence']) and verify_evidence(dict(event)) is True,
              'transport evidence not verified')
    new_dest = replace(dest, attempt=new_attempt, generation=gen,
                       operation=event['operation'])
    return replace(state, clock_ms=now, destinations=tuple(
                   new_dest if d.chat == dest.chat else d for d in state.destinations))


def ready_for_settlement(state):
    """Initial sends only. Outer ledger must also prove exact FIFO transition."""
    return all(d.attempt.phase == 'acknowledged' and _int(d.attempt.message_id, 1)
               for d in state.destinations)
