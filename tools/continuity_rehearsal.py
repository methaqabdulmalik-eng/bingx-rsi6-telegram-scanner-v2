"""Cross-runner transport rehearsal: public synthetic fixture, no network or secrets.

The Actions upload/download transports only this encrypted test fixture; GitHub
production run metadata is simulated. This is not a production handoff.
"""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import tempfile

from cloud_continuity import Context, WORKFLOW, ARTIFACT, prepare, finish, begin_scanner, mark_scanner_complete
from delivery_state import new_record, restore_fields
from session_state import initialize, restore, seal
from state_store import SessionCheckpoint
from manual_publisher import ManualPublisher
from signal_outbox import DurableOutbox, restore_observation

KEY = bytes(range(32))  # PUBLIC TEST KEY. NEVER USE FOR PRODUCTION.
REPO = 'fixture/scanner'
SHA = 'a' * 40
FIRST = Context(REPO, 42, 'main', 101, 1, SHA, 'workflow_dispatch')
SECOND = Context(REPO, 42, 'main', 102, 2, SHA, 'schedule')
THIRD = Context(REPO, 42, 'main', 103, 3, SHA, 'schedule')
CONTEXTS = (FIRST, SECOND, THIRD)


def row(ctx, *, status='in_progress', conclusion=None):
    return dict(id=ctx.run_id, run_number=ctx.number, run_attempt=1,
                workflow_id=9, path=WORKFLOW, head_branch=ctx.branch,
                head_sha=ctx.sha, event=ctx.event, status=status, conclusion=conclusion,
                repository={'id': ctx.repo_id}, head_repository={'id': ctx.repo_id})


class FixtureAPI:
    def __init__(self, ctx, blob=None):
        self.ctx, self.blob = ctx, blob
        self.rows = [row(ctx)]
        self.rows.extend(row(c, status='completed', conclusion='success')
                         for c in CONTEXTS if c.number < ctx.number)

    def get(self, path):
        if path == f'/actions/runs/{self.ctx.run_id}': return row(self.ctx)
        if path == '/actions/workflows/9/runs?per_page=100':
            return {'total_count': len(self.rows), 'workflow_runs': self.rows}
        previous = self.ctx.run_id - 1
        if path == f'/actions/runs/{previous}/artifacts?per_page=100' and self.ctx.number > 1:
            return {'total_count': 1, 'artifacts': [dict(id=7, name=ARTIFACT, expired=False, workflow_run={'id': previous})]}
        raise AssertionError('Unexpected fixture API path')

    def download(self, artifact_id):
        if self.ctx.number <= 1 or artifact_id != 7 or self.blob is None:
            raise AssertionError('Unexpected fixture artifact download')
        return self.blob


def produce(path):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d); api = FixtureAPI(FIRST)
        prepare(root, api, KEY, FIRST, bootstrap=True, owner=123, channel='-100456',
                restore_fn=restore, initialize_fn=initialize)
        finish(root, api, KEY, FIRST, seal_fn=seal)
        api = FixtureAPI(SECOND, (root/'state.enc').read_bytes())
        root = root/'second'; root.mkdir()
        prepare(root, api, KEY, SECOND, bootstrap=False, owner=None, channel=None,
                restore_fn=restore, initialize_fn=initialize)
        begin_scanner(root, KEY, SECOND)
        alert = SessionCheckpoint(root/'alert_state.json')
        state = alert.load(); state['zones']['FIXTURE-USDT|1h'] = 'long'
        record = new_record('short', dict(symbol='PENDING-USDT', timeframe='1h', direction='SHORT',
                            price=1, rsi=99, detected_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
                            detected_monotonic=100, volume_text='N/A', candle_time=0, candle_status='Live'),
                            ['123', '-100456'])
        record['session'] = 'synthetic-prior-session'  # fixed prior-process identity
        record['destinations']['123'] = {'status':'acknowledged','message_id':11}
        record['destinations']['-100456'] = {'status':'in_flight'}
        state['deliveries'] = {'PENDING-USDT|1h':record}; alert.save(state)
        outbox = DurableOutbox(alert, alert.load())
        outbox.enqueue(dict(symbol='QUEUED-USDT', timeframe='1h', rsi=4,
                            signal_price='12.3456789', detected_at='2026-01-01T00:00:00+00:00',
                            detected_monotonic=100, candle_time=0, candle_status='Live',
                            volume_text='500 USDT'))
        manual = SessionCheckpoint(root/'manual_state.json'); state = manual.load()
        state['manual']['records']['9'] = {'message_id':9,'status':'acknowledged','album':None,
                                         'ready_at':0,'attempts':1,'destination_id':99}
        manual.save(state)
        mark_scanner_complete(root, KEY, SECOND)
        finish(root, api, KEY, SECOND, seal_fn=seal)
        data = (root/'state.enc').read_bytes()
        if len(data) > 16384 or b'FIXTURE-USDT' in data: raise ValueError('Unsafe rehearsal artifact')
        # GitHub upload action reads as the host runner user; synthetic-only file.
        with path.open('xb') as output: output.write(data)
        path.chmod(0o644)
        print(f'Produced synthetic encrypted fixture ({len(data)} bytes)')


def consume(path):
    data = path.read_bytes()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d); api = FixtureAPI(THIRD, data)
        lineage = prepare(root, api, KEY, THIRD, bootstrap=False, owner=None, channel=None,
                          restore_fn=restore, initialize_fn=initialize)
        if lineage['previous'] != 102: raise ValueError('Invalid rehearsal lineage')
        begin_scanner(root, KEY, THIRD)
        checkpoint = SessionCheckpoint(root/'alert_state.json')
        alert = checkpoint.load()
        outbox = DurableOutbox(checkpoint, alert)
        pending = outbox.pending()
        if len(pending) != 1 or pending[0]['id'] != 1:
            raise ValueError('Durable queue lost during transfer')
        snapshot = restore_observation(pending[0])
        if (snapshot['symbol'] != 'QUEUED-USDT' or snapshot['rsi'] != 4
                or snapshot['signal_price'] != '12.3456789' or snapshot['volume_text'] != '500 USDT'):
            raise ValueError('Durable snapshot changed during transfer')
        record = alert['deliveries']['PENDING-USDT|1h']
        if (alert['zones'] != {'FIXTURE-USDT|1h':'long'}
                or record['destinations']['123']['status'] != 'acknowledged'
                or record['destinations']['-100456']['status'] != 'uncertain'
                or restore_fields(record)['detected_monotonic'] is not None):
            raise ValueError('Alert history or delivery safety lost')
        def forbidden(*args, **kwargs): raise AssertionError('No external calls in rehearsal')
        publisher = ManualPublisher(root/'manual_state.json', 123, '-100456', forbidden, RuntimeError,
                                    checkpoint=SessionCheckpoint(root/'manual_state.json'))
        if publisher.records['9']['destination_id'] != 99 or publisher.run_one():
            raise ValueError('Manual receipt history lost')
        mark_scanner_complete(root, KEY, THIRD)
        finish(root, api, KEY, THIRD, seal_fn=seal)
        print('Verified synthetic cross-runner state, receipts, uncertainty, durable queue and lineage; no external delivery')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('produce','consume')); p.add_argument('path', type=Path)
    a = p.parse_args(); {'produce':produce,'consume':consume}[a.mode](a.path)
