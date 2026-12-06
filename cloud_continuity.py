"""Strict, fail-closed cloud handoff for the disabled production workflow.

GitHub run ordering and a trusted workflow are prerequisites, not a distributed
lock. Never fall back across a run which may have performed external delivery.
"""
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import os
import stat
from pathlib import Path
import re

from state_store import atomic_write, canonical, digest, latest, backup_path

WORKFLOW = '.github/workflows/scan.yml'
ARTIFACT = 'scanner-state-p13'
MARKER = '.session-lineage.json'
COMPLETION = '.session-complete.json'
STARTED = '.session-started.json'
WAITING = frozenset(('queued', 'pending', 'requested', 'waiting'))
EVENTS = frozenset(('schedule', 'workflow_dispatch'))


def positive(value):
    return type(value) is int and value > 0


@dataclass(frozen=True)
class Context:
    repo: str
    repo_id: int
    branch: str
    run_id: int
    number: int
    sha: str
    event: str

    def __post_init__(self):
        if (not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', self.repo)
                or not all(positive(x) for x in (self.repo_id, self.run_id, self.number))
                or not self.branch or not re.fullmatch(r'[0-9a-f]{40}', self.sha)
                or self.event not in EVENTS):
            raise ValueError('Invalid cloud run context')

    @classmethod
    def from_env(cls, env):
        repo, branch = env['GITHUB_REPOSITORY'], env['GITHUB_REF_NAME']
        if (env.get('GITHUB_RUN_ATTEMPT') != '1'
                or env.get('GITHUB_REF_TYPE') != 'branch'
                or env.get('GITHUB_WORKFLOW_REF') != f'{repo}/{WORKFLOW}@refs/heads/{branch}'):
            raise ValueError('Unverified workflow identity or attempt')
        return cls(repo, int(env['GITHUB_REPOSITORY_ID']), branch,
                   int(env['GITHUB_RUN_ID']), int(env['GITHUB_RUN_NUMBER']),
                   env['GITHUB_SHA'], env['GITHUB_EVENT_NAME'])


def _identity(row, ctx, workflow_id):
    if (not isinstance(row, dict) or not positive(row.get('id'))
            or not positive(row.get('run_number')) or not positive(row.get('run_attempt'))
            or not positive(row.get('workflow_id')) or row['workflow_id'] != workflow_id
            or row.get('path') != WORKFLOW or row.get('head_branch') != ctx.branch
            or row.get('event') not in EVENTS
            or not isinstance(row.get('head_sha'), str)
            or not re.fullmatch(r'[0-9a-f]{40}', row['head_sha'])
            or any(not isinstance(row.get(k), dict) or row[k].get('id') != ctx.repo_id
                   or type(row[k].get('id')) is not int for k in ('repository', 'head_repository'))):
        raise ValueError('Unexpected run identity')
    return row


def _current(row, ctx, workflow_id):
    _identity(row, ctx, workflow_id)
    if (row['id'] != ctx.run_id or row['run_number'] != ctx.number
            or row['head_sha'] != ctx.sha or row['event'] != ctx.event
            or row['run_attempt'] != 1 or row.get('status') != 'in_progress'
            or row.get('conclusion') is not None):
        raise ValueError('Current run is not the verified active first attempt')


def _safe_skip(api, row, ctx):
    # Only the exact same trusted source revision may prove it never entered
    # the scanner step. Missing job/step records are NOT proof of no delivery.
    if (row.get('status') != 'completed' or row.get('conclusion') not in
            ('failure', 'cancelled', 'timed_out', 'skipped')
            or row['run_attempt'] != 1 or row['head_sha'] != ctx.sha):
        return False
    jobs = api.get(f"/actions/runs/{row['id']}/attempts/1/jobs?per_page=100")
    if (not isinstance(jobs, dict) or type(jobs.get('total_count')) is not int
            or jobs['total_count'] != 1):
        return False
    rows = jobs.get('jobs')
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        return False
    job = rows[0]
    if (not positive(job.get('run_id')) or job['run_id'] != row['id']
            or not positive(job.get('run_attempt')) or job['run_attempt'] != 1
            or job.get('head_sha') != ctx.sha or job.get('name') != 'scan'
            or job.get('status') != 'completed'):
        return False
    steps = job.get('steps')
    if not isinstance(steps, list) or not all(isinstance(x, dict) for x in steps):
        return False
    scanner = [x for x in steps if x.get('name') == 'Run continuous REST scanner']
    return (len(scanner) == 1 and scanner[0].get('status') == 'completed'
            and scanner[0].get('conclusion') == 'skipped')


def resolve(api, ctx, *, bootstrap=False):
    current = api.get(f'/actions/runs/{ctx.run_id}')
    if not isinstance(current, dict) or not positive(current.get('workflow_id')):
        raise ValueError('Current workflow ID unavailable')
    workflow_id = current['workflow_id']
    _current(current, ctx, workflow_id)
    page = api.get(f'/actions/workflows/{workflow_id}/runs?per_page=100')
    runs = page.get('workflow_runs') if isinstance(page, dict) else None
    if (not isinstance(runs, list) or not 1 <= len(runs) <= 100
            or type(page.get('total_count')) is not int or page['total_count'] < len(runs)):
        raise ValueError('Invalid workflow run inventory')
    # A bounded lookback is deliberate: fail closed if the immediate sequence
    # cannot be verified rather than selecting the last successful run blindly.
    indexed = {}
    ids = set()
    for row in runs:
        _identity(row, ctx, workflow_id)
        n = row['run_number']
        if n in indexed or row['id'] in ids:
            raise ValueError('Duplicate run metadata')
        indexed[n] = row
        ids.add(row['id'])
        if n < ctx.number and row.get('status') != 'completed':
            raise ValueError('Earlier run not terminal; refusing overlapping handoff')
        if n > ctx.number and (row.get('status') not in WAITING
                              or row.get('conclusion') is not None or row['run_attempt'] != 1):
            raise ValueError('Newer run already started or finished; refusing handoff')
    _current(indexed.get(ctx.number), ctx, workflow_id)
    if bootstrap:
        if ctx.event != 'workflow_dispatch' or ctx.number != 1 or any(n < ctx.number for n in indexed):
            raise ValueError('Bootstrap allowed only on verified first manual run')
        return workflow_id, None, ()
    skipped = []
    for number in range(ctx.number - 1, max(0, ctx.number - 100), -1):
        row = indexed.get(number)
        if row is None:
            raise ValueError('Missing predecessor sequence; explicit recovery required')
        if row.get('status') == 'completed' and row.get('conclusion') == 'success' and row['run_attempt'] == 1:
            return workflow_id, row['id'], tuple(skipped)
        if not _safe_skip(api, row, ctx):
            raise ValueError('Predecessor may have delivered messages; explicit recovery required')
        skipped.append(row['id'])
    raise ValueError('No verified successful predecessor')


def artifact_id(api, previous):
    page = api.get(f'/actions/runs/{previous}/artifacts?per_page=100')
    rows = page.get('artifacts') if isinstance(page, dict) else None
    if (not isinstance(rows, list) or len(rows) > 100
            or type(page.get('total_count')) is not int or page['total_count'] != len(rows)
            or not all(isinstance(x, dict) for x in rows)):
        raise ValueError('Incomplete artifact inventory')
    matches = [x for x in rows if x.get('name') == ARTIFACT]
    if len(matches) != 1 or matches[0].get('expired') is not False or not positive(matches[0].get('id')):
        raise ValueError('Unique unexpired predecessor artifact required')
    item = matches[0]
    if 'workflow_run' in item and (not isinstance(item['workflow_run'], dict)
                                   or not positive(item['workflow_run'].get('id'))
                                   or item['workflow_run']['id'] != previous):
        raise ValueError('Artifact belongs to another run')
    return item['id']


def anchors(root):
    result = {}
    for name in ('alert_state.json', 'manual_state.json'):
        path = root / name
        if not path.is_file() or not backup_path(path).is_file():
            raise ValueError('Both checkpoint copies required')
        gen, state, repair = latest(path)
        if gen <= 0 or repair:
            raise ValueError('Incomplete or inconsistent checkpoint')
        result[name] = [gen, digest(gen, state)]
    return result


def _mac(key, value):
    lineage_key = hmac.new(key, b'R00.4.1-E lineage key', hashlib.sha256).digest()
    return hmac.new(lineage_key, b'R00.4.1-E marker\x00' + canonical(value), hashlib.sha256).hexdigest()


def prepare(root, api, key, ctx, *, bootstrap, owner, channel, restore_fn, initialize_fn):
    root = Path(root)
    marker = root / MARKER
    if any(p.exists() or p.is_symlink() for p in (marker, root/STARTED, root/COMPLETION, root/'state.enc')):
        raise ValueError('Existing cloud handoff marker or output')
    workflow, previous, skipped = resolve(api, ctx, bootstrap=bootstrap)
    if bootstrap:
        initialize_fn(root, owner, channel)
    else:
        restore_fn(root, api.download(artifact_id(api, previous)), key, ctx.repo, previous)
    payload = {'kind': 'restore', 'context': asdict(ctx), 'workflow': workflow, 'previous': previous,
               'skipped': list(skipped), 'bootstrap': bootstrap, 'anchors': anchors(root)}
    atomic_write(marker, canonical({'payload': payload, 'mac': _mac(key, payload)}))
    return payload


def _read_signed(root, name, key, ctx):
    marker = Path(root) / name
    fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'r', encoding='utf-8') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 16384:
            raise ValueError('Unsafe lineage record')
        record = json.load(stream)
    if not isinstance(record, dict) or set(record) != {'payload', 'mac'}:
        raise ValueError('Invalid lineage record')
    payload = record['payload']
    if (not isinstance(payload, dict) or not isinstance(record['mac'], str)
            or not hmac.compare_digest(record['mac'], _mac(key, payload))
            or payload.get('context') != asdict(ctx)):
        raise ValueError('Lineage authentication or context mismatch')
    return payload


def read_lineage(root, key, ctx):
    payload = _read_signed(root, MARKER, key, ctx)
    if type(payload.get('bootstrap')) is not bool or payload.get('kind') != 'restore':
        raise ValueError('Invalid restore lineage')
    return payload


def verify_start(root, key, ctx):
    """Before scanner traffic, require the exact state restored for this run."""
    root = Path(root)
    if any(p.exists() or p.is_symlink() for p in (root/'state.enc', root/COMPLETION, root/STARTED)):
        raise ValueError('Cloud run already started, completed or sealed')
    payload = read_lineage(root, key, ctx)
    if payload['bootstrap'] or anchors(root) != payload['anchors']:
        raise ValueError('Scanner cannot start from bootstrap or changed restored state')
    return payload


def begin_scanner(root, key, ctx):
    """Claim the one local scanner invocation before any traffic, under session_lock."""
    root = Path(root)
    lineage = verify_start(root, key, ctx)
    payload = {'kind': 'started', 'context': asdict(ctx), 'restore_mac': _mac(key, lineage)}
    atomic_write(root/STARTED, canonical({'payload': payload, 'mac': _mac(key, payload)}))


def _verified_start(root, key, ctx, lineage):
    started = _read_signed(root, STARTED, key, ctx)
    if started.get('kind') != 'started' or started.get('restore_mac') != _mac(key, lineage):
        raise ValueError('Scanner start proof does not match restore lineage')
    return started


def _check_progress(current, initial):
    for name, (gen, sha) in current.items():
        old_gen, old_sha = initial[name]
        if gen < old_gen or (gen == old_gen and sha != old_sha):
            raise ValueError('Checkpoint rolled back or changed at same generation')


def mark_scanner_complete(root, key, ctx):
    """Called under the scanner's session lock only after a clean return."""
    root = Path(root)
    if any(p.exists() or p.is_symlink() for p in (root/COMPLETION, root/'state.enc')):
        raise ValueError('Cloud run already completed or sealed')
    lineage = read_lineage(root, key, ctx)
    if lineage['bootstrap']:
        raise ValueError('Bootstrap cannot mark scanner completion')
    started = _verified_start(root, key, ctx, lineage)
    current = anchors(root)
    _check_progress(current, lineage['anchors'])
    payload = {'kind': 'complete', 'context': asdict(ctx), 'anchors': current,
               'restore_mac': _mac(key, lineage), 'start_mac': _mac(key, started)}
    atomic_write(root/COMPLETION, canonical({'payload': payload, 'mac': _mac(key, payload)}))


def finish(root, api, key, ctx, *, seal_fn):
    root = Path(root)
    out = root / 'state.enc'
    if out.exists() or out.is_symlink():
        raise ValueError('Cloud run already sealed')
    payload = read_lineage(root, key, ctx)
    workflow, previous, skipped = resolve(api, ctx, bootstrap=payload['bootstrap'])
    if (workflow, previous, list(skipped)) != (payload['workflow'], payload['previous'], payload['skipped']):
        raise ValueError('Lineage changed since restore')
    current_anchors = anchors(root)
    if payload['bootstrap']:
        if current_anchors != payload['anchors'] or any(p.exists() or p.is_symlink() for p in (root/STARTED, root/COMPLETION)):
            raise ValueError('Bootstrap must not execute scanner operations')
    else:
        completion = _read_signed(root, COMPLETION, key, ctx)
        started = _verified_start(root, key, ctx, payload)
        if (completion.get('start_mac') != _mac(key, started)
                or completion.get('kind') != 'complete' or completion.get('restore_mac') != _mac(key, payload)
                or completion.get('anchors') != current_anchors):
            raise ValueError('No verified final scanner state or state changed after completion')
    _check_progress(current_anchors, payload['anchors'])
    atomic_write(out, seal_fn(root, key, ctx.repo, ctx.run_id))
