import getopt
import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path


def run(*args):
    return subprocess.check_output(args, timeout=3, text=True, stderr=subprocess.DEVNULL)


def owners(info, allow_other=False):
    # Как в master_fail2ban_inspect, но сверяем FD и исполняемый файл также без socket activation.
    pattern = r'\("(sshd|sshd-session|systemd)",pid=([1-9][0-9]*),fd=([0-9]+)\)'
    if allow_other:
        pattern = r'\("([^"\s]+)",pid=([1-9][0-9]*),fd=([0-9]+)\)'
    users = info.split()[0]
    if not re.fullmatch(r'users:\(' + pattern + '(?:,' + pattern + r')*\)', users):
        raise ValueError
    inode, = re.findall(r'\bino:([1-9][0-9]*)\b', info)
    paths = {'sshd': ('/usr/sbin/sshd',),
             'sshd-session': ('/usr/lib/openssh/sshd-session', '/usr/libexec/openssh/sshd-session'),
             'systemd': ('/usr/lib/systemd/systemd', '/lib/systemd/systemd')}
    result = {}
    for name, pid, fd in re.findall(pattern, users):
        process = Path('/proc', pid)
        if os.readlink(process/'fd'/fd) != 'socket:[' + inode + ']':
            raise ValueError
        if name in paths:
            if not any(os.path.exists(p) and os.path.samefile(process/'exe', p) for p in paths[name]):
                raise ValueError
        else:
            exe = os.readlink(process/'exe')
            if (pid == '1' or os.path.basename(exe) in paths or not os.path.samefile(process/'exe', exe) or
                    any(os.path.exists(p) and os.path.samefile(process/'exe', p) for group in paths.values() for p in group)):
                raise ValueError
            name = 'other'
        result[pid] = name
    return result


def target(port, kind):
    seen = set()
    for row in run('ss', '-H', '-ltnpe', '-O', 'sport = :' + port).splitlines():
        state, _, _, addr, _, info = row.split(None, 5)
        if state != 'LISTEN' or addr.rsplit(':', 1)[1] != port:
            return False
        seen.update(owners(info, allow_other=True).values())
    if kind == 'other':
        return seen == {'other'}
    return kind == 'ssh' and 'sshd' in seen and seen <= {'sshd', 'systemd'}


def endpoint(value):
    host, port = value.rsplit(':', 1)
    ip = ipaddress.ip_address(host.strip('[]'))
    # Dual-stack сокет ядро показывает как mapped; SSH_CONNECTION при этом только IPv4.
    return str(getattr(ip, 'ipv4_mapped', None) or ip), port


def connection(src, sport, dst, port, since):
    rows = run('ss', '-HtnpeO', 'state', 'established', 'sport = :' + port)
    matches = []
    for row in rows.splitlines():
        _, _, local, remote, info = row.split(None, 4)
        if endpoint(local) == (dst, port) and endpoint(remote) == (src, sport):
            matches.append(owners(info))
    processes, = matches
    # Только транспорт разделяют monitor и его потомок. Канал -R тоже принадлежит sshd, но не monitor.
    if len(processes) != 2 or len(set(processes.values())) != 1:
        return False
    # Идём от CLI к monitor (fork сразу после accept), а не к новому shell ControlMaster.
    pid = str(os.getppid())
    for _ in range(64):
        if pid in ('0', '1'):
            return False
        proc = Path('/proc', pid)
        stat = (proc/'stat').read_text().rsplit(')', 1)[1].split()
        parent = stat[1]
        if pid in processes:
            if processes.pop(pid) == 'systemd' or (processes and parent not in processes):
                return False
            if not processes:
                if proc.stat().st_uid != os.geteuid():
                    return False
                # Нижняя граница тика /proc/PID/stat и since — от загрузки, без поправок системных часов.
                start = int(stat[19]) * 1_000_000_000 // os.sysconf('SC_CLK_TCK')
                return start > int(since) >= 0
        elif os.path.basename(os.readlink(proc/'exe')) in ('tmux', 'screen', 'sshd', 'sshd-session'):
            return False
        pid = parent
    return False


def unit_state(unit, properties):
    text = run('systemctl', 'show', '-p', 'Id,LoadState,ActiveState,' + properties, unit)
    state = {}
    for line in text.splitlines():
        key, sep, value = line.partition('=')
        if not sep or (key in state and key != 'Listen'):
            raise ValueError
        state[key] = (state.get(key, '') + ' ' + value).strip()
    if state['LoadState'] != 'loaded' or state['ActiveState'] != 'active':
        return None
    return state


def activated(pid, addresses):
    sockets = ('ssh.socket', 'sshd.socket')
    services = ('ssh.service', 'sshd.service')
    units = []
    for name in sockets:
        try:
            unit = unit_state(name, 'Listen,Triggers')
        except subprocess.CalledProcessError:
            continue
        if unit and unit not in units:
            units.append(unit)
    unit, = units
    if unit['Id'] not in sockets or unit['Triggers'] not in services:
        return False
    service = unit_state(unit['Triggers'], 'MainPID')
    if not service or service['Id'] not in services or service['MainPID'] != pid:
        return False
    streams = unit['Listen'].split()
    return (len(streams) == 2 * len(addresses) and streams[1::2] == ['(Stream)'] * len(addresses)
            and sorted(streams[::2]) == sorted(addresses))


def listeners(port, required):
    config = run('/usr/sbin/sshd', '-T').splitlines()
    ports = {'22', port}
    if sorted(row[5:] for row in config if row.startswith('port ')) != sorted(ports):
        return False
    expected = [row[14:] for row in config if row.startswith('listenaddress ')]
    # Оба порта должны иметь одинаковое wildcard-покрытие, без лишних или повторных привязок.
    families = {addr.rsplit(':', 1)[0] for addr in expected}
    if required and required not in families:
        return False
    if (not families or not families <= {'0.0.0.0', '[::]'} or
            sorted(expected) != sorted(host + ':' + p for host in families for p in ports)):
        return False
    actual, addresses, daemons = [], [], set()
    for row in run('ss', '-H', '-ltnpe', '-O').splitlines():
        state, _, _, addr, _, info = row.split(None, 5)
        host, p = addr.rsplit(':', 1)
        if p not in ports:
            if '("sshd",pid=' in info or '("sshd-session",pid=' in info:
                return False
            continue
        processes = owners(info)
        pid, = [pid for pid, name in processes.items() if name == 'sshd']
        shared = '1' in processes
        if (state != 'LISTEN' or pid == '1' or Path('/proc', pid).stat().st_uid != 0 or
                processes != ({pid: 'sshd', '1': 'systemd'} if shared else {pid: 'sshd'})):
            return False
        daemons.add((pid, shared))
        if host in ('*', '[::]') and 'v6only:0' in info.split():
            addr = '[::]:' + p
            actual.append('0.0.0.0:' + p)
        elif host == '[::]' and 'v6only:1' not in info.split():
            return False
        actual.append(addr)
        addresses.append(addr)
    if sorted(actual) != sorted(expected):
        return False
    (pid, shared), = daemons
    # sshd -T без аргументов не описывает демон с другим -f, -p или -o.
    cmd = Path('/proc', pid, 'cmdline').read_text().replace('\0', ' ').split(' [listener]', 1)[0]
    args = re.sub(r'^sshd: ', '', cmd).split()
    options, rest = getopt.getopt(args[1:], 'Deqf:E:')
    if (not args or os.path.basename(args[0]) != 'sshd' or rest or
            any(k == '-f' and v != '/etc/ssh/sshd_config' for k, v in options)):
        return False
    return not shared or activated(pid, addresses)


if __name__ == '__main__':
    probe = {'connection': connection, 'listeners': listeners, 'target': target}[sys.argv[1]]
    if probe(*sys.argv[2:]):
        print('ok')
