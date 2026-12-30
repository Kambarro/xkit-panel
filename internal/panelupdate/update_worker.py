#!/usr/bin/env python3
"""Independent panel update/recovery transaction; installed from a verified build.
Filesystem publication and SQLite snapshots delegate to the canonical Go helper.
No code from the replacement panel is used for rollback or job supervision.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parent
CFG: dict = {}
TOOL = ROOT / 'xkit-panel-tool'


def digest(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def command(args, timeout=120, data=None):
    p = subprocess.run([str(x) for x in args], input=data, text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if p.returncode:
        raise RuntimeError('command failed: ' + str(args[0]) + ' (exit ' + str(p.returncode) + ')')
    return p.stdout


def helper(op, obj):
    result = command([TOOL, '--recovery-file', op], data=json.dumps(obj))
    return json.loads(result) if result.strip() else None


def load_config(expected_seal=None):
    global CFG
    raw = (ROOT / 'installed.json').read_bytes()
    if expected_seal is not None and hashlib.sha256(raw).hexdigest() != expected_seal:
        raise RuntimeError('independent recovery bundle changed')
    seal = json.loads(raw)
    for name in ('xkit-panel-tool', 'update_worker.py', 'allowed_signers', 'config.json', 'xkit-panel-recovery.sh'):
        if digest(ROOT / name) != seal.get(name):
            raise RuntimeError('independent recovery helper damaged: ' + name)
    CFG = json.loads((ROOT / 'config.json').read_text())
    return CFG


def step(job, name=None, failed=False):
    # In-memory timestamps never add a write or subprocess while the service is stopped.
    now = time.monotonic_ns()
    steps = job['_steps']
    if steps and steps[-1]['state'] == 'running':
        steps[-1].update(state='failed' if failed else 'done',
                         duration_ms=(now - job['_tick']) // 1000000)
    if name:
        steps.append({'name': name, 'state': 'running'})
        job['_tick'] = now


def state(job, status, **extra):
    value = {'status': status, 'job_id': job['id'], 'target_version': job['tag'],
             'channel': job['channel'], 'previous_version': job.get('previous', {}).get('version', ''),
             'version': job.get('previous', {}).get('version', ''), 'restored': False, **extra}
    value['steps'] = job['_steps']
    helper('write', {'path': CFG['result'], 'data': value})
    helper('write', {'path': job['status_path'], 'data': value})


def build_info(path):
    b = json.loads(command([path, '--build-info'], timeout=5))
    pattern = r'[0-9]+\.[0-9]+\.[0-9]+' + (r'-dev\.[0-9]+' if b.get('channel') == 'dev' else '')
    if b.get('protocol') != 1 or b.get('channel') not in ('main', 'dev') or not re.fullmatch(pattern, b.get('version', '')):
        raise RuntimeError('build lacks safe update protocol or valid identity')
    return b


def service_state(name):
    p = subprocess.run(['systemctl', 'is-active', '--', name], text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
    value = p.stdout.strip()
    if p.returncode == 0 and value == 'active':
        return True
    if value in ('inactive', 'failed') and p.returncode == 3:
        return False
    raise RuntimeError('cannot determine service state: ' + name)


def health(want, timeout):
    until = time.monotonic() + timeout
    while True:
        try:
            with urllib.request.urlopen(CFG['health_url'], timeout=2) as r:
                h = json.load(r)
            if h.get('panel') == 'ok' and h.get('version', '').lstrip('v') == want['version'].lstrip('v'):
                if want.get('commit') and h.get('commit') != want['commit']:
                    raise RuntimeError('recovered build identity mismatch')
                return
        except Exception:
            pass
        if time.monotonic() >= until:
            raise RuntimeError('panel health/build identity did not become ready')
        time.sleep(0.2)


def snapshot(where, info, recovery=False):
    helper('snapshot', {'bin': CFG['bin'], 'db': CFG['db'], 'dir': str(where),
                        'build': info, 'files': CFG.get('files', []), 'recovery': recovery})


def restore(where, data):
    helper('restore', {'dir': str(where), 'bin': CFG['bin'], 'db': CFG['db'], 'restore_data': data})


def restore_services(previous):
    command(['systemctl', 'daemon-reload'])
    if previous.get('xray'):
        command(['systemctl', 'restart', '--', 'xray'])
    if previous.get('nginx'):
        command(['nginx', '-t'])
        command(['systemctl', 'reload', '--', 'nginx'])


def check_dns(want, rollback, data_source):
    # Only the verified executable (never a plan, tag or baseline manifest)
    # can declare support for carrying an unresolved DNS state forward.
    if want.get('dns_state_v1') is True and data_source == rollback:
        return
    for directory in {rollback, data_source}:
        try:
            import sqlite3
            uri = (directory / 'panel.db.snapshot').as_uri() + '?mode=ro'
            db = sqlite3.connect(uri, uri=True)
            try:
                blocked, = db.execute("""
                    SELECT EXISTS(SELECT 1 FROM nodes WHERE enabled=1 AND health='unverified')
                        OR EXISTS(SELECT 1 FROM settings WHERE key GLOB 'exit_dns_decision_v1:*')
                """).fetchone()
            finally:
                db.close()
        except Exception as error:
            raise RuntimeError('Не удалось проверить состояние DNS в снимке БД') from error
        if blocked:
            raise RuntimeError('Сначала завершите сверку DNS и дождитесь подтверждения состояния нод')


def transaction(job):
    # The descriptor stays owned by the independent worker across panel restart.
    lock = open(CFG['db'] + '.restore.lock', 'a+b')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise RuntimeError('another update/restore job holds the durable lock')
    stopped = mutated = False
    previous_services = {}
    rollback = Path(job['status_path']).parent / 'previous-state'
    try:
        job['_steps'] = []
        step(job, 'prepare')
        state(job, 'preparing')  # announcement only AFTER acquiring the lock
        delay = job.get('not_before', 0) - time.time()
        if delay > 0:
            time.sleep(min(delay, 2))  # allow the launching HTTP response to flush
        candidate = Path(job['candidate'])
        if digest(candidate) != job['sha256']:
            raise RuntimeError('staged candidate checksum changed')
        want = build_info(candidate)
        if want['version'].lstrip('v') != job['tag'].lstrip('v') or want['channel'] != job['channel']:
            raise RuntimeError('signed build identity does not match selected release/channel')
        try:
            old = build_info(CFG['bin'])
        except Exception:
            if not job.get('recovery'):
                raise
            old = {'version': '', 'channel': 'unknown', 'commit': '', 'protocol': 1}
        job['previous'] = old
        previous_services['panel'] = service_state(CFG['service'])
        for name, file in (('xray', '/usr/local/bin/xray'), ('nginx', '/etc/nginx/conf.d/xkit-panel.conf')):
            previous_services[name] = service_state(name) if file in CFG.get('files', []) and Path(file).exists() else False
        required = sum(Path(p).stat().st_size for p in (CFG['bin'], CFG['db']) if Path(p).exists()) * 3 + 50 * 1024 * 1024
        if shutil.disk_usage(Path(CFG['db']).parent).free < required:
            raise RuntimeError('insufficient space for verified rollback snapshots')
        step(job, 'backup')
        state(job, 'preparing')
        snapshot(rollback, old, bool(job.get('recovery')))  # early backup failure must not stop the panel
        baseline = Path(CFG['db']).parent / 'stable-baseline'
        data_source = rollback
        if job.get('restore_data'):
            if not job.get('confirmed'):
                raise RuntimeError('data rollback requires --restore-data --yes; changes after snapshot will be lost')
            m = helper('verify', {'dir': str(baseline)})
            if m['build']['channel'] != 'main':
                raise RuntimeError('saved baseline is not a main build')
            data_source = baseline
        step(job, 'database')
        state(job, 'preparing')
        check_dns(want, rollback, data_source)
        # Probe a snapshot, never the live DB; candidate cannot migrate user data.
        try:
            command([candidate, '--check-db', data_source / 'panel.db.snapshot'])
        except Exception as error:
            raise RuntimeError('selected build cannot safely read this DB schema; explicit SSH --restore-data --yes returns pre-dev data and loses post-snapshot changes') from error
        step(job, 'stop')
        state(job, 'installing')
        stopped = True  # stop can partially succeed before returning an error
        command(['systemctl', 'stop', '--', CFG['service']])
        step(job, 'snapshot')
        snapshot(rollback, old, bool(job.get('recovery')))  # refresh after quiesce: preserve final committed writes
        check_dns(want, rollback, data_source)
        if job['channel'] == 'dev':
            if old['channel'] == 'main':
                snapshot(baseline, old)
            else:
                m = helper('verify', {'dir': str(baseline)})
                if m['build']['channel'] != 'main':
                    raise RuntimeError('dev update requires a complete saved main baseline')
        step(job, 'replace')
        mutated = True  # includes a late fsync failure after rename
        if job.get('restore_data'):
            restore(baseline, True)
            restore_services(previous_services)
        helper('copy', {'source': str(candidate), 'destination': CFG['bin'], 'mode': 493})
        if previous_services['panel'] or job.get('recovery'):
            step(job, 'start')
            command(['systemctl', 'start', '--', CFG['service']])
            step(job, 'health')
            health(want, job.get('timeout', 90))
        step(job)
        state(job, 'applied', version=want['version'], commit=want.get('commit', ''))
    except Exception as original:
        recovery_errors = []
        restored = False
        step(job, 'rollback' if stopped else None, failed=True)
        if stopped:
            try:
                command(['systemctl', 'stop', '--', CFG['service']])
                if mutated:
                    restore(rollback, True)
                    restore_services(previous_services)
                if previous_services.get('panel'):
                    command(['systemctl', 'start', '--', CFG['service']])
                    health(job['previous'], job.get('timeout', 90))
                restored = True
            except Exception as recovery_error:
                recovery_errors.append(str(recovery_error))
        step(job, failed=bool(recovery_errors))
        message = str(original)
        if recovery_errors:
            message += '; rollback failed: ' + '; '.join(recovery_errors)
        outcome = 'rolled_back' if mutated and restored else 'failed'
        state(job, outcome, error=message, restored=restored)
        raise RuntimeError(message)
    finally:
        lock.close()


def get_json(url):
    with urllib.request.urlopen(url, timeout=15) as r:
        return json.load(r)


def download(url, dest, limit):
    with urllib.request.urlopen(url, timeout=30) as r, open(dest, 'xb') as f:
        size = 0
        while True:
            chunk = r.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise RuntimeError('release download exceeds size limit')
            f.write(chunk)
        f.flush()
        os.fsync(f.fileno())


def verify_elf(path):
    machine = {'x86_64': 62, 'aarch64': 183, 'arm64': 183}.get(platform.machine())
    with open(path, 'rb') as f:
        h = f.read(64)
    if len(h) < 64 or h[:6] != b'\x7fELF\x02\x01' or struct.unpack('<H', h[18:20])[0] != machine:
        raise RuntimeError('candidate ELF architecture mismatch')


def recover(args):
    jobs = Path(CFG['db']).parent / 'update-jobs'
    jobs.mkdir(mode=0o700, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix='recover-', dir=jobs))
    if args.restore_data and not args.yes:
        raise RuntimeError('--restore-data requires --yes: changes after the pre-dev snapshot will be lost')
    if args.offline:
        baseline = Path(CFG['db']).parent / 'stable-baseline'
        manifest = helper('verify', {'dir': str(baseline)})
        candidate = baseline / 'xkit-panel'
        info = manifest['build']
        if info['channel'] != 'main':
            raise RuntimeError('offline baseline is not a main build')
        tag = info['version']
    else:
        api = CFG.get('api_base', 'https://api.github.com/repos/kambarro/xkit-panel')
        release = get_json(api + '/releases/latest')
        tag = release.get('tag_name', '')
        if release.get('prerelease') or release.get('draft') or not re.fullmatch(r'v?[0-9]+\.[0-9]+\.[0-9]+', tag):
            raise RuntimeError('GitHub did not return a valid published stable release')
        arch = {'x86_64': '64', 'aarch64': 'arm64-v8a', 'arm64': 'arm64-v8a'}.get(platform.machine())
        if not arch:
            raise RuntimeError('unsupported panel architecture')
        asset = 'xkit-panel-linux-' + arch
        base = CFG.get('download_base', 'https://github.com/kambarro/xkit-panel/releases/download') + '/' + tag
        candidate = directory / asset
        download(base + '/' + asset, candidate, 256 * 1024 * 1024)
        sums, sig = directory / 'SHA256SUMS', directory / 'SHA256SUMS.sig'
        download(base + '/SHA256SUMS', sums, 1024 * 1024)
        download(base + '/SHA256SUMS.sig', sig, 65536)
        command(['ssh-keygen', '-Y', 'verify', '-f', ROOT / 'allowed_signers', '-I', 'xkit-release', '-n', 'xkit-release', '-s', sig], data=sums.read_text())
        matches = [line.split()[0].lower() for line in sums.read_text().splitlines() if len(line.split()) == 2 and line.split()[1].lstrip('*') == asset]
        if len(matches) != 1 or digest(candidate) != matches[0]:
            raise RuntimeError('signed release SHA256 mismatch')
        verify_elf(candidate)
        candidate.chmod(0o700)
    verify_elf(candidate)
    info = build_info(candidate)
    job = {'id': directory.name, 'tag': tag, 'channel': 'main', 'candidate': str(candidate),
           'sha256': digest(candidate), 'status_path': str(directory / 'status.json'),
           'recovery': True, 'restore_data': args.restore_data, 'confirmed': args.yes}
    transaction(job)
    print('Panel restored to published main ' + info['version'] if not args.offline else 'Panel restored from saved main baseline')


def main():
    global ROOT, TOOL
    parser = argparse.ArgumentParser(description='Independent XKIT Panel recovery; no HTTP API or primary binary required')
    if Path(__file__).name == 'guarded_worker.py':
        parser.add_argument('--bundle', nargs=2, required=True, help=argparse.SUPPRESS)
    parser.add_argument('action', choices=('recover', 'apply'))
    parser.add_argument('plan', nargs='?')
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--restore-data', action='store_true', help='restore pre-dev DB/config; post-snapshot changes will be lost')
    parser.add_argument('--yes', action='store_true', help='confirm data loss when --restore-data is selected')
    args = parser.parse_args()
    if getattr(args, 'bundle', None):
        ROOT = Path(args.bundle[0])
        TOOL = ROOT / 'xkit-panel-tool'
        load_config(args.bundle[1])
    else:
        load_config()
    if args.action == 'apply':
        if not args.plan:
            raise RuntimeError('job plan required')
        transaction(json.loads(Path(args.plan).read_text()))
    else:
        recover(args)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('Recovery/update failed: ' + str(error), file=sys.stderr)
        sys.exit(1)
