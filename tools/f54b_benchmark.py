"""Offline comparison of F.5.3 and F.5.4b with the same scanner harness.
Run only in a network-denied disposable test environment.
"""
import argparse
from collections import defaultdict
import json
import logging
from unittest.mock import patch

import fenced_vault
from incremental_fenced_vault import IncrementalFencedVault
from incremental_head import RecordCodec
from tools.f5_benchmark import run


def measure(pairs, signals, latency, limit, incremental):
    legacy = fenced_vault.FencedVault
    counts = defaultdict(int)
    original_seal = RecordCodec._seal

    def seal(codec, key, kind, name, rev, value, maximum):
        blob = original_seal(codec, key, kind, name, rev, value, maximum)
        counts[kind + '_bytes'] += len(blob)
        counts[kind + '_writes'] += 1
        return blob

    class Factory:
        @classmethod
        def create(cls, path, scope, key, root, **kw):
            _, pin = legacy.create(path, scope, key, root, **kw)
            store = IncrementalFencedVault(path, scope, key, synthetic_only=True)
            return store, store.migrate_from_legacy(pin, reviewed=True)

    with patch.object(RecordCodec, '_seal', seal):
        with patch.object(fenced_vault, 'FencedVault', Factory if incremental else legacy):
            result = run(pairs, signals, latency, limit, atomic_fifo_completion=True)
    result['incremental'] = incremental
    result['incremental_encrypted_counts_including_migration'] = dict(counts)
    if not result['first_send_before_final_scan']:
        # Report separately: a fast scan can finish before first send even
        # without a barrier. Do not claim independence from this observation.
        result['first_send_order_note'] = 'First send was not observed before final scan'
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--repeats', type=int, choices=(1, 2, 3), default=2)
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    for pairs, signals, latency, limit in [(550, 5, 5, 64), (64, 32, 20, 64)]:
        for rep in range(args.repeats):
            for mode in ([False, True] if rep % 2 == 0 else [True, False]):
                result = measure(pairs, signals, latency, limit, mode)
                result['repeat'] = rep + 1
                print('F54B_BENCHMARK ' + json.dumps(result, allow_nan=False), flush=True)


if __name__ == '__main__':
    main()
