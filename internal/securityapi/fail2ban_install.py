import json, os, shutil, subprocess, sys


def install_error(message):
    sys.exit('F2B_FAIL: ' + message)


def require_nft():
    try:
        raw = subprocess.check_output(['nft', '-j', 'list', 'tables'], stderr=subprocess.DEVNULL, timeout=5)
        if isinstance(json.loads(raw).get('nftables'), list):
            return
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
        pass
    install_error('не удалось проверить nft; проверьте nftables вручную')


# postinst может и включить службу через deb-systemd-helper, и запустить её.
# Приватные подмены живут ровно столько, сколько дерево apt/dpkg, даже при обрыве SSH.
package_guard = """
for tool in /usr/bin/systemctl /usr/bin/deb-systemd-helper /usr/bin/deb-systemd-invoke /usr/sbin/invoke-rc.d /usr/sbin/update-rc.d /usr/sbin/service; do
    mount --bind /bin/true "$tool"
done
exec apt-get "$@"
"""


def install_package(package, *extra):
    audit = subprocess.run(['dpkg', '--audit'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
    if audit.returncode or audit.stdout.strip():
        install_error('проверьте незавершённые операции dpkg')
    cmd = ['unshare', '--mount', '--propagation', 'private', '/bin/sh', '-ec', package_guard, 'xkit',
           'install', '-y', '-qq', package, *extra, '--no-remove', '--no-upgrade', '--no-install-recommends',
           '-o', 'Dpkg::Options::=--force-confold']
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='l', NEEDRESTART_SUSPEND='1')
    if subprocess.call(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL):
        install_error('не удалось безопасно установить ' + package + ' (unshare/apt/dpkg)')


def check_nft_unit():
    p = subprocess.run(['systemctl', 'show', 'nftables.service', '-p', 'LoadState,ActiveState,UnitFileState'],
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=5)
    state = dict(line.split('=', 1) for line in p.stdout.splitlines() if '=' in line)
    absent = state.get('LoadState') == 'not-found' and not state.get('UnitFileState') and p.returncode in (0, 4)
    disabled = not p.returncode and state.get('UnitFileState') in ('disabled', 'masked', 'masked-runtime')
    if state.get('ActiveState') != 'inactive' or not (absent or disabled):
        install_error('проверьте состояние и автозапуск nftables.service вручную')


def ensure_nft():
    if not shutil.which('nft'):
        check_nft_unit()
        install_package('nftables')
        check_nft_unit()
    require_nft()


def install_fresh(base, update=False):
    from pathlib import Path
    state = subprocess.call(['systemctl', 'is-active', '--quiet', 'fail2ban'], timeout=5)
    if state not in (3, 4):
        install_error('не подтверждено отсутствие активной службы Fail2ban')
    if update:
        if subprocess.call(['apt-get', 'update', '-qq'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL):
            install_error('apt-get update')
    ensure_nft()
    if os.path.lexists(base) or shutil.which('fail2ban-client'):
        install_error('обнаружена существующая установка Fail2ban')
    install_package('fail2ban', 'python3-systemd')
    defaults = Path(base) / 'jail.d' / 'defaults-debian.conf'
    if (Path(base).is_symlink() or defaults.parent.is_symlink() or
            (os.path.lexists(defaults) and not stock_defaults(defaults))):
        install_error('обнаружена нестандартная политика Fail2ban')
    require_nft()
