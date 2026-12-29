#!/usr/bin/env bash
# Настоящий UFW только в одноразовых namespaces. SSH и systemd — заглушки.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
host_net=$(readlink /proc/self/ns/net)
failed=0
for scenario in inactive-before-drop inactive-cut6 inactive-policy inactive-shadow inactive-custom-before inactive-custom-after inactive-custom-init inactive-late-loss inactive-late-init \
  inactive inactive6 inactive-extra inactive-foreign inactive-started inactive-enable-error inactive-disable-error inactive-post inactive-live inactive-mv inactive-raw \
  active4 active6 active-comment active-drift active-rollback inactive-partial inactive-before; do
unshare -Urmpnf --mount-proc --propagation private env -i PATH="$PATH" LC_ALL=C \
  scenario="$scenario" HOST_NET="$host_net" SRC="$PWD" TMPDIR=/tmp bash -esuo pipefail <<'LAB' || { echo "FAIL: $scenario" >&2; failed=1; }
[[ $$ == 1 && $EUID == 0 && -n $HOST_NET && $(readlink /proc/self/ns/net) != "$HOST_NET" ]]
[[ $(ip -o link | cut -d: -f2 | xargs) == lo ]]
for dir in /run /var /tmp /etc/ufw /etc/ssh; do mount -t tmpfs -o mode=755 tmpfs "$dir"; done
cd /tmp
# Копируем только штатный conffile пакета, не настройки машины.
[[ $(md5sum /etc/default/ufw | cut -d' ' -f1) == a921dd9d167380b04de4bc911915ea44 ]]
cp /etc/default/ufw defaults
mount -t tmpfs -o mode=755 tmpfs /etc/default
cp defaults /etc/default/ufw
cp /usr/share/ufw/iptables/*.rules /etc/ufw/
cp /usr/share/ufw/{ufw.conf,after.init,before.init} /etc/ufw/
mkdir /etc/ufw/applications.d /var/log
: > /etc/ufw/sysctl.conf
ip link set lo up
ip addr add 192.0.2.10/32 dev lo
awk '/^genSSHPort\(\)/ {copy=1} /^# MPTCP disable/ {exit} copy' "$SRC/install.sh" > block
grep -qx masterSSH block
DATA_DIR=/tmp TMP=/tmp/work
mkdir "$TMP"
peer_addr=192.0.2.1
local_addr=192.0.2.10
if [[ $scenario == active6 || $scenario == inactive6 ]]; then
  peer_addr=2001:db8::1
  local_addr=2001:db8::10
  ip -6 addr add "$local_addr/128" dev lo nodad
fi
SSH_CONNECTION="$peer_addr 55555 $local_addr 22"
echo 24123 > ssh_port
cfg=/etc/ssh/sshd_config
: > "$cfg"
sshd() {
  if [[ $1 == -T ]]; then awk '$1=="Port" {print "port",$2; seen=1} END{if(!seen) print "port 22"}' "$3"; fi
}
systemctl() {
  if [[ $1 == reload ]]; then echo reload >> reloads; fi
  [[ $1 == daemon-reload || ${*: -1} == ssh.service ]]
}
mv() {
  if [[ $scenario == inactive-before-drop || $scenario == inactive-late-* ]] && [[ ${*: -1} == /tmp/ssh_port ]]; then
    case $scenario in
      inactive-late-loss) iptables -D ufw-user-input -p tcp --dport 443 -j ACCEPT ;;
      inactive-late-init) printf '\n# administrative changes\n' >> /etc/ufw/after.init ;;
      inactive-before-drop) iptables -I ufw-before-input -s 203.0.113.1 -j DROP ;;
    esac
    iptables -S > admin-filter
    return 1
  fi
  if [[ $scenario == inactive-mv || $scenario == inactive-raw ]] && [[ ${*: -1} == /tmp/ssh_port ]]; then
    if [[ $scenario == inactive-raw ]]; then
      ip6tables -A ufw6-user-output -p tcp --dport 9999 -j DROP
    else
      ufw allow 24123/tcp comment admin >/dev/null
    fi
    ufw show added > replaced
    return 1
  fi
  if [[ $scenario == active-rollback && ${*: -1} == /tmp/ssh_port ]]; then
    ufw show added > applied
    return 1
  fi
  command mv "$@"
}
ssh-keyscan() { echo 'localhost ssh-ed25519 fixture'; }
ss() {
  if [[ $* == *established* ]]; then
    echo "0 0 [$local_addr]:22 [$peer_addr]:55555 users:((\"sshd\",pid=$$,fd=4))"
  fi
}
# UID путей пакета в user namespace не отображается в root.
filter_uid() { grep -Ev "^WARN: uid is 0 but '(/|/etc|/lib(/ufw(/ufw-init)?)?|/usr(/sbin(/ufw)?)?)' is owned by 65534$"; }
exec 2> >(filter_uid >&2)
if [[ $scenario == inactive-partial ]]; then
  # Только в приватном mount namespace: ошибка после реальной записи v4, до v6.
  backend=$(/usr/bin/python3 -IB -c 'import ufw.backend_iptables as b; print(b.__file__)')
  cp "$backend" backend.py
  cat >> backend.py <<'PY'
_set_rule = UFWBackendIptables.set_rule
def fail_after_v4(self, rule, *args, **kwargs):
    result = _set_rule(self, rule, *args, **kwargs)
    if not rule.remove and not rule.v6 and rule.dport == '24123':
        with open('/etc/ufw/user.rules') as f, open('/tmp/applied', 'w') as saved:
            saved.write(f.read())
        raise UFWError('lab: after IPv4 write')
    return result
UFWBackendIptables.set_rule = fail_after_v4
PY
  mount --bind backend.py "$backend"
elif [[ $scenario == inactive* && $scenario != inactive-before ]]; then
  frontend=$(/usr/bin/python3 -IB -c 'import ufw.frontend as f; print(f.__file__)')
  cp "$frontend" frontend.py
  cat >> frontend.py <<'PY'
import os, subprocess
from pathlib import Path
case = os.environ.get('scenario')
def mark(name, value=''):
    Path('/tmp', name).write_text(value)

def add(ui, spec, comment):
    cmd = parse_command(['/usr/sbin/ufw', 'allow', *spec.split(), 'comment', comment])
    _action(ui, 'allow', cmd.data['rule'], cmd.data['iptype'])

_action = UFWFrontend.do_action
def inject(self, action, rule, ip_version, force=False):
    if action == 'disable':
        mark('disabled')
        if case == 'inactive-disable-error':
            raise RuntimeError('lab: disable failed')
    result = _action(self, action, rule, ip_version, force)
    if action == 'allow' and not rule.remove and rule.v6 and rule.dport == '443' and rule.get_comment().startswith('XKIT:'):
        mark('writer', str(os.getpid()))
        mark('applied', self.get_show_added())
        if case == 'inactive-foreign':
            add(self, '24123/tcp', 'admin  policy')
            add(self, 'from 192.0.2.1 to any port 22 proto tcp', 'admin')
            add(self, 'from ::/0 to any port 443 proto tcp', 'admin6')
            mark('replaced', self.get_show_added())
        if case == 'inactive-extra':
            add(self, '9999/tcp', 'admin')
            mark('replaced', self.get_show_added())
        if case == 'inactive-started':
            _action(self, 'enable', '', '', True)
            mark('replaced', self.get_show_added())
    if action == 'enable':
        mark('enabled', str(os.getpid()))
        # Отдельный процесс не должен получить штатный lock даже внутри enable.
        subprocess.run(['/usr/bin/python3', '-IB', '-c', '''import fcntl
with open('/run/ufw.lock','w') as f:
    try: fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError: pass
    else: raise SystemExit('lab: unlocked enable')'''], check=True)
        if case in ('inactive-enable-error', 'inactive-disable-error'):
            raise RuntimeError('lab: after real enable')
        if case == 'inactive-post':
            add(self, 'from ::/0 to any port 443 proto tcp', 'admin6')
            mark('replaced', self.get_show_added())
        if case == 'inactive-live':
            subprocess.run(['ip6tables','-D','ufw6-user-input','-p','tcp','--dport','24123','-j','ACCEPT'], check=True)
            mark('lost')
        drift = {'inactive-cut6': 'ip6tables -D ufw6-before-input -j ufw6-user-input',
                 'inactive-policy': 'iptables -P INPUT ACCEPT',
                 'inactive-shadow': 'iptables -I ufw-before-input -p tcp --dport 24123 -j DROP'}
        if case in drift:
            args = drift[case].split()
            subprocess.run(args, check=True)
            mark('admin-filter', subprocess.check_output([args[0], '-S'], text=True))
    return result
UFWFrontend.do_action = inject
PY
  mount --bind frontend.py "$frontend"
fi
ufw() {
  if [[ $scenario == inactive && $* == '--force enable' ]]; then
    # Старый разрыв между снятием lock и отдельной командой enable.
    command ufw --force reset >/dev/null || return 1
    echo 'lab: reset before CLI enable' >&2
  fi
  command ufw "$@" 2> >(filter_uid >&2) || return 1
  if [[ $scenario == inactive-before && $* == 'status verbose' && -e reloads && ! -e replaced ]]; then
    command ufw allow 24123/tcp comment 'admin  policy' >/dev/null || return 1
    command ufw show added > replaced
  fi
  # Подмена между последним app info и захватом блокировки записи.
  if [[ $scenario == active-drift && $1 == app && -e reloads ]]; then
    printf '[ispmanager]\ntitle=Lab\ndescription=Changed\nports=24123/tcp\n' > /etc/ufw/applications.d/lab
  fi
}
case $scenario in
  inactive-custom-before) printf '\n*filter\n-I ufw-before-input -p tcp --dport 22 -j DROP\nCOMMIT\n' >> /etc/ufw/before.rules ;;
  inactive-custom-after) printf '\n# administrative changes\n' >> /etc/ufw/after6.rules ;;
  inactive-custom-init) printf '\n# administrative changes\n' >> /etc/ufw/before.init ;;
  active-comment) printf '\n# administrative changes\n' >> /etc/ufw/before.rules ;;
esac
if [[ $scenario == active* ]]; then
  app_ports=1500/tcp
  if [[ $scenario == active6 ]]; then app_ports='1500,1501/tcp|5353/udp|5500:5510/tcp'; fi
  printf '[ispmanager]\ntitle=Lab\ndescription=Lab profile\nports=%s\n' "$app_ports" > /etc/ufw/applications.d/lab
  ufw allow 80/tcp
  ufw allow 443
  ufw allow 22/tcp
  if [[ $scenario == active-comment ]]; then ufw allow ispmanager comment 'admin  lab   profile'
  else ufw allow ispmanager; fi
  if [[ $scenario == active6 ]]; then
    ufw allow 8443/tcp comment admin
    ufw allow 8443/udp comment hy2
    ufw allow 21000/udp
  fi
  ufw --force enable
  before=$(ufw status verbose)
  rules_before=$(ufw show added)
  ufw app info ispmanager
  printf '%s\n%s\n' "$before" "$rules_before"
fi
if [[ $scenario == active-drift || $scenario == active-rollback || $scenario == inactive-* ]]; then
  set +e
  (set -e; source ./block) > output 2>&1
  rc=$?
  set -e
  if [[ $scenario == inactive-* ]]; then
    trap 'echo "Ошибка $scenario на строке $LINENO, rc=$rc"; filter_uid <output; ufw show added' ERR
  fi
  [[ $rc != 0 && ! -s $cfg && $(grep -cx reload reloads) == 2 ]]
  if [[ $scenario == inactive-* ]]; then
    added=$(ufw show added)
    case $scenario in
      inactive-custom-*)
        [[ ! -e writer && ! -e enabled && ! -e disabled && $added == *$'\n(None)' ]]
        [[ $(ufw status) == 'Status: inactive' ]]
        grep -q 'нестандартный файл UFW' output
        echo "PASS: $scenario, no activation"
        exit 0 ;;
      inactive-before-drop|inactive-cut6|inactive-policy|inactive-shadow|inactive-late-*)
        [[ ! -e disabled && $added == "$(<applied)" && -s admin-filter ]]
        grep -q 'откат UFW не подтверждён' output
        grep -qx ENABLED=yes /etc/ufw/ufw.conf
        if [[ $scenario == inactive-late-init ]]; then grep -q 'нестандартный файл UFW: /etc/ufw/after.init' output; fi
        if [[ $scenario == inactive-cut6 ]]; then cmp admin-filter <(ip6tables -S)
        else cmp admin-filter <(iptables -S); fi
        iptables -C ufw-user-input -s 192.0.2.1 -p tcp --dport 22 -j ACCEPT
        ip6tables -C ufw6-user-input -p tcp --dport 24123 -j ACCEPT
        echo "PASS: $scenario, unknown filter preserved"
        exit 0 ;;
      inactive-started|inactive-mv|inactive-raw|inactive-post|inactive-disable-error)
        [[ $(ufw status) == 'Status: active'* ]]
        if [[ $scenario == inactive-disable-error ]]; then
          grep -q 'lab: disable failed' output
          [[ $added == "$(<applied)" ]]
        else
          [[ ! -e disabled && $added == "$(<replaced)" ]]
          if [[ $scenario == inactive-started ]]; then [[ ! -e enabled ]]; fi
          if [[ $scenario == inactive-raw ]]; then ip6tables -C ufw6-user-output -p tcp --dport 9999 -j DROP; fi
        fi
        iptables -C ufw-user-input -s 192.0.2.1 -p tcp --dport 22 -j ACCEPT
        echo "PASS: $scenario, active ACL preserved"
        exit 0 ;;
      *) [[ $(ufw status) == 'Status: inactive' ]] ;;
    esac
    if [[ $scenario == inactive-enable-error || $scenario == inactive-live ]]; then
      if [[ $scenario == inactive-live ]]; then [[ -e lost ]]; else grep -q 'lab: after real enable' output; fi
      [[ -e disabled && $added == *$'\n(None)' ]]
      grep -qx ENABLED=no /etc/ufw/ufw.conf
    elif [[ $scenario == inactive-extra ]]; then
      [[ ! -e enabled && ! -e disabled && $added == "$(grep -v 'XKIT:' replaced)" ]]
      grep -q "9999/tcp comment 'admin'" replaced
    elif [[ $scenario == inactive-partial ]]; then
      grep -q '24123' applied
      grep -q 'lab: after IPv4 write' output
      [[ $added == *$'\n(None)' ]]
    else
      grep -Fxq "ufw allow 24123/tcp comment 'admin  policy'" replaced
      [[ $added == "$(grep -v 'XKIT:' replaced)" ]]
      for file in /etc/ufw/user{,6}.rules; do grep -q '^### tuple ### allow tcp 24123 ' "$file"; done
      if [[ $scenario == inactive-foreign ]]; then
        [[ ! -e enabled && ! -e disabled ]]
        grep -q "^ufw allow 24123/tcp comment 'XKIT:ssh" applied
        grep -q "port 22 proto tcp comment 'admin'" replaced
        grep -q "443/tcp comment 'admin6'" replaced
        grep -q '^### tuple ### allow tcp 443 ' /etc/ufw/user6.rules
        if grep -q '^### tuple ### allow tcp 443 ' /etc/ufw/user.rules; then exit 1; fi
        grep -q 'Проверьте правило UFW' output
      fi
    fi
    echo "PASS: $scenario, rollback preserved administrative ACL"
    exit 0
  elif [[ $scenario == active-drift ]]; then
    grep -q 'ispmanager.*изменился' output
  else
    grep -q '^ufw allow from 192.0.2.1 to any port 24123 proto tcp ' applied
  fi
  [[ $(ufw status verbose) == "$before" && $(ufw show added) == "$rules_before" ]]
  echo "PASS: $scenario, original SSH and ACL restored"
  exit 0
fi
source ./block
[[ $SSH_PORT == 24123 && $SSH_FALLBACK_22 == 1 ]]
grep -qx 'Port 22' "$cfg"
grep -qx 'Port 24123' "$cfg"
added=$(ufw show added)
if [[ $scenario == inactive || $scenario == inactive6 ]]; then
  cmp writer enabled
  after=$(ufw status verbose)
  [[ $added != *8443* && $added != *udp* && $after != *8443* ]] || { echo 'FAIL unexpected 8443 or UDP rule'; exit 1; }
  for port in 80 443 24123; do
    [[ $(grep -c "^$port/tcp .*ALLOW IN .*Anywhere" <<< "$after") == 2 ]]
  done
  grep -q '^ufw allow 443/tcp ' <<< "$added"
  grep -Fq "ufw allow from $peer_addr to any port 22 proto tcp " <<< "$added"
  v4=$(iptables -S ufw-user-input)
  v6=$(ip6tables -S ufw6-user-input)
  [[ $v4 != *8443* && $v6 != *8443* ]]
  iptables -C ufw-user-input -p tcp --dport 443 -j ACCEPT
  ip6tables -C ufw6-user-input -p tcp --dport 443 -j ACCEPT
  echo "PASS: $scenario UFW, locked activation, web TCP 80/443 only, no 8443 rule"
else
  after=$(ufw status verbose)
  [[ $(grep -v '24123' <<< "$added") == "$rules_before" ]]
  [[ $(grep -v '24123' <<< "$after") == "$before" ]]
  [[ $(grep -c '24123' <<< "$after") == 1 ]]
  [[ $(grep '24123' <<< "$added") == "ufw allow from $peer_addr to any port 24123 proto tcp comment 'XKIT:ssh-"* ]]
  [[ $(awk '/24123/ {print $1,$2,$3,$4}' <<< "$after") == "24123/tcp ALLOW IN $peer_addr" ]]
  echo "PASS: $scenario ispmanager, only peer $peer_addr added"
fi
LAB
done
exit "$failed"
