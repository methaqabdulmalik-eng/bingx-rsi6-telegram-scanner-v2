"""Draft pure transition policy. NOT an authenticated ledger or transport.
Only a trusted adapter may supply classified evidence and provider time.
"""
from dataclasses import dataclass, replace

MAX_ATTEMPTS = 4  # proposed fixture limit; production policy requires review

@dataclass(frozen=True)
class Attempt:
    number: int = 0
    phase: str = 'pending'
    retry_at_ms: int = 0
    message_id: int | None = None


def transition(a: Attempt, event: str, now_ms: int, *, message_id=None, retry_after_ms=0) -> Attempt:
    if type(now_ms) is not int or now_ms < 0 or type(retry_after_ms) is not int or retry_after_ms < 0:
        raise ValueError('invalid provider time')
    if not isinstance(a, Attempt) or a.phase not in ('pending','intent','exposed','acknowledged','uncertain','exhausted'):
        raise ValueError('invalid attempt state')
    if event != 'ack' and message_id is not None:
        raise ValueError('unexpected receipt')
    if event != 'confirmed_rejection' and retry_after_ms:
        raise ValueError('unexpected retry delay')
    if event == 'intent' and a.phase == 'pending' and now_ms >= a.retry_at_ms and a.number < MAX_ATTEMPTS:
        return replace(a, number=a.number+1, phase='intent', retry_at_ms=0)
    if event == 'expose' and a.phase == 'intent':
        return replace(a, phase='exposed')
    if event == 'cancel_before_exposure' and a.phase == 'intent':
        return replace(a, number=a.number-1, phase='pending')
    if event == 'ack' and a.phase == 'exposed' and type(message_id) is int and 0 < message_id < 2**63:
        return replace(a, phase='acknowledged', message_id=message_id)
    if event == 'unknown' and a.phase == 'exposed':
        return replace(a, phase='uncertain')
    if event == 'confirmed_rejection' and a.phase == 'exposed':
        return replace(a, phase='pending' if a.number < MAX_ATTEMPTS else 'exhausted', retry_at_ms=now_ms+retry_after_ms)
    raise ValueError('transition not authorized')
