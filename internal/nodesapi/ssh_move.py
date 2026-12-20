"""One transient systemd service, controlled through the original SSH session."""
import fcntl
import ipaddress
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import time


def require(ok):
    if not ok:
        raise RuntimeError('SSH transition not confirmed')


def run(*args):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=12, check=True)
    require(not result.stderr.strip())
    return result.stdout.strip()


def exchange(event):
    print(event, flush=True)
    require(select.select([sys.stdin], [], [], 40)[0])
    return sys.stdin.readline().strip()


def has_ufw():
    if shutil.which('ufw'):
        return True
    require(not Path('/etc/ufw').exists() and not Path('/usr/sbin/ufw').exists())
    return False


def added():
    # `status` cannot see saved rules on an inactive firewall.
    lines = run('ufw', 'show', 'added').splitlines()
    require(len(lines) >= 2 and lines[0] == "Added user rules (see 'ufw status' for running firewall):")
    return [] if lines[1:] == ['(None)'] else lines[1:]


def status():
    rows = run('ufw', 'status').splitlines()
    require(rows and rows[0] in ('Status: active', 'Status: inactive'))
    for row in rows[1:]:
        fields = row.split('#')[0].split()
        if not fields or fields == ['To', 'Action', 'From'] or fields == ['--', '------', '----']:
            continue
        require('ALLOW' in fields and not {'DENY', 'REJECT', 'LIMIT'}.intersection(fields))
    return rows


def firewall(src, dst, port):
    if not has_ufw():
        return
    before = status()[0]
    saved = added()
    # Conservative whitelist. Never insert ahead of user rules, override a
    # limit, update another owner's comment, or guess about a range/profile.
    for rule in saved:
        text = rule.split(' comment ', 1)[0]
        if text == 'ufw allow OpenSSH':
            continue
        match = re.fullmatch(r'ufw allow (\d+)(?:/(?:tcp|udp))?', text) or re.fullmatch(
            r'ufw allow (?:from [0-9a-fA-F.:/]+ )?to [0-9a-fA-F.:/]+ port (\d+)(?: proto (?:tcp|udp))?', text)
        require(match and int(match[1]) != int(port))
    spec = ['allow', 'from', src, 'to', dst, 'port', port, 'proto', 'tcp']
    owner = 'xkit-ssh-' + secrets.token_hex(12)
    prefix = 'ufw ' + ' '.join(spec)
    entry = prefix + " comment '" + owner + "'"

    # UFW cannot atomically delete only if the comment still matches.
    # Verify installation only; the panel flags manual review on rollback.
    run('ufw', *spec, 'comment', owner)
    require([r for r in added() if r.split(' comment ', 1)[0] == prefix] == [entry])
    rows = status()
    require(rows[0] == before)
    if before == 'Status: active':
        expected = [dst, port + '/tcp', 'ALLOW', 'IN', src, '#', owner]
        require(any(row.replace('(v6)', '').split() in (expected, expected[:3] + expected[4:])
                    for row in rows[1:]))


def service_only():
    # Socket activation needs different listener ownership and restart
    # semantics. Never stop/restart the socket carrying our control session.
    for unit in ('ssh.socket', 'sshd.socket'):
        require(run('systemctl', 'show', '-p', 'ActiveState', '--value', unit) == 'inactive')
        require(run('systemctl', 'show', '-p', 'UnitFileState', '--value', unit) in ('', 'disabled', 'masked'))
    require(run('systemctl', 'is-active', 'ssh.service') == 'active')


def check(path, expected):
    run('sshd', '-t', '-f', str(path))
    config = run('sshd', '-T', '-f', str(path)).splitlines()
    require(sorted(line for line in config if line.startswith('port ')) ==
            sorted('port ' + p for p in expected))


def listening(port):
    return run('ss', '-Hlnpt', 'sport = :' + port)


def move(src, dst, port, path, legacy=False):
    peer = os.environ['SSH_CONNECTION'].split()
    require(len(peer) == 4 and peer[0] == src and peer[2:] == [dst, '22'])
    require(all(str(ipaddress.ip_address(a)) == a for a in (src, dst)))
    require(10000 <= int(port) <= 65535 and port == str(int(port)))
    try:
        service_only()
        require(not path.is_symlink() and path.is_file() and path.stat().st_nlink == 1)
        check(path, ['22'])
        require('sshd' in listening('22') and not listening(port))
    except (RuntimeError, subprocess.SubprocessError):
        # No writes yet. Distinguish this safe refusal from an SSH disconnect.
        return 'unchanged'
    original = path.read_bytes()
    body = re.sub(rb'(?im)^[ \t]*port[ \t=]+22[ \t]*(?:#.*)?$', b'', original)
    single = b'Port ' + port.encode() + b'\n' + body
    dual = b'Port 22\n' + single
    current = original

    def apply(content, ports, restoring=False):
        nonlocal current
        require(path.read_bytes() == current)
        with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
            candidate = Path(tmp) / 'candidate'
            shutil.copy2(path, candidate)
            os.chown(candidate, path.stat().st_uid, path.stat().st_gid)
            candidate.write_bytes(content)
            check(candidate, ports)
            require(path.read_bytes() == current)
            os.replace(candidate, path)
            current = content
        try:
            run('systemctl', 'reload', 'ssh.service')
        except (RuntimeError, subprocess.SubprocessError):
            if not restoring:
                raise
        for attempt in range(10):
            # Start only with a validated recovery config if SIGHUP killed
            # the listener. Never restart/stop an active sshd or its sessions.
            if restoring and attempt == 2 and not listening('22') and not listening(port):
                run('systemctl', 'start', 'ssh.service')
            if all(('sshd' in listening(p)) == (p in ports) for p in ('22', port)):
                return
            time.sleep(.2)
        raise RuntimeError('listener mismatch')

    jail = None
    both = '22,' + port
    jail_errors = (SystemExit, OSError, subprocess.SubprocessError, ValueError)

    def restore_dual():
        nonlocal retrying_jail
        # Never reopen 22 until the running jail covers both listeners.
        if jail:
            try:
                jail.protect(both)
            except jail_errors:
                retrying_jail = True
                time.sleep(.2)
                jail.protect(both)
                retrying_jail = False
        if current != dual or not listening('22') or not listening(port):
            apply(dual, ['22', port], restoring=True)

    armed = committed = retrying_jail = False
    try:
        if legacy:
            try:
                jail = globals()['MigrationJail'](src)
                jail.protect(both)
            except jail_errors:
                return 'fail2ban'
        firewall(src, dst, port)
        apply(dual, ['22', port])
        action = exchange('protected-dual ' + port if jail else 'dual')
        if action == 'abort':
            return
        require(action == 'saving')
        if jail:
            try:
                jail.verify(both)
            except jail_errors:
                return 'fail2ban'
        armed = True
        action = exchange('armed')
        if action == 'abort':
            armed = False
            return
        require(action == 'finish')
        service_only()
        apply(single, [port])
        event = 'single'
        if jail:
            try:
                jail.protect(port)
                event = 'protected-single ' + port
            except jail_errors:
                event = 'fail2ban'
        action = exchange(event)
        if action == 'commit' and jail:
            require(event != 'fail2ban')
            try:
                jail.verify(port)
            except jail_errors:
                action = exchange('fail2ban')
                require(action == 'recover')
        if action == 'recover':
            if jail:
                restore_dual()
            else:
                apply(dual, ['22', port])
            require(exchange('restored-dual') == 'abort')
            armed = False
            return
        require(action == 'commit')
        committed = True
    finally:
        # Until DB write is possible, restore the original byte-for-byte.
        # Once armed, keep both paths only if protection is confirmed.
        if not committed:
            if armed:
                if not retrying_jail:
                    restore_dual()
            else:
                if current != original:
                    apply(original, ['22'], restoring=True)
                if jail:
                    jail.protect('22')


if __name__ == '__main__':
    os.environ['LC_ALL'] = 'C'
    with open('/run/xkit-ssh-move.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(sys.argv[4:] in ([], ['legacy']))
        outcome = move(*sys.argv[1:4], Path('/etc/ssh/sshd_config'), legacy=bool(sys.argv[4:]))
        print(outcome or 'done', flush=True)
