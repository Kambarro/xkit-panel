#!/usr/bin/env bash
# Контракт установщика с реальным UFW только в одноразовых namespaces.
# CLI панели, SSH и systemd — заглушки. Откат worker этим тестом не проверяется.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
host_net=$(readlink /proc/self/ns/net)
failed=0
for scenario in inactive-before-drop inactive-cut6 inactive-policy inactive-shadow inactive-custom-before inactive-custom-after inactive-custom-init inactive-late-loss inactive-late-init \
  inactive inactive6 inactive-extra inactive-foreign inactive-started inactive-enable-error inactive-disable-error inactive-post inactive-live inactive-mv inactive-raw \
  active4 active6 active-restricted active-openssh active-comment active-drift active-rollback inactive-partial inactive-before; do
unshare -Urmpnf --mount-proc --propagation private env -i PATH="$PATH" LC_ALL=C \
  scenario="$scenario" HOST_NET="$host_net" SRC="$PWD" TMPDIR=/tmp bash -esuo pipefail <<'LAB' || { echo "FAIL: $scenario" >&2; failed=1; }
[[ $$ == 1 && $EUID == 0 && -n $HOST_NET && $(readlink /proc/self/ns/net) != "$HOST_NET" ]]
[[ $(ip -o link | cut -d: -f2 | xargs) == lo ]]
for dir in /run /var /tmp /etc/default /etc/ufw /etc/ssh; do mount -t tmpfs -o mode=755 tmpfs "$dir"; done
cd /tmp
# Только синтетическая политика и штатные файлы пакета, без conffile хоста.
cat > /etc/default/ufw <<'DEFAULTS'
IPV6=yes
DEFAULT_INPUT_POLICY=DROP
DEFAULT_OUTPUT_POLICY=ACCEPT
DEFAULT_FORWARD_POLICY=DROP
DEFAULT_APPLICATION_POLICY=SKIP
MANAGE_BUILTINS=no
IPT_SYSCTL=/etc/ufw/sysctl.conf
IPT_MODULES=
DEFAULTS
cp /usr/share/ufw/iptables/*.rules /etc/ufw/
cp /usr/share/ufw/{ufw.conf,after.init,before.init} /etc/ufw/
mkdir /etc/ufw/applications.d /var/log
: > /etc/ufw/sysctl.conf
ip link set lo up
ip addr add 192.0.2.10/32 dev lo
awk '/^genSSHPort\(\)/ {copy=1} /^# MPTCP disable/ {exit} copy' "$SRC/install.sh" > block
grep -qx masterSSH block
awk '/^TMP=\$\(mktemp -d\)/ {copy=1} /^# === проверка комплектов/ {exit} copy' "$SRC/install.sh" > cleanup
DATA_DIR=/tmp DEV_PANEL=panel F2B_FRESH=1 PANEL_VERIFIED=1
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
  if [[ $1 == reload ]]; then
    echo reload >> reloads
    if [[ $scenario == active-drift ]]; then
      printf '[ispmanager]\ntitle=Lab\ndescription=Changed\nports=24123/tcp\n' > /etc/ufw/applications.d/lab
    elif [[ $scenario == inactive-before ]]; then
      ufw allow 24123/tcp comment 'admin  policy' >/dev/null
    fi
  fi
  [[ $1 == daemon-reload || ${*: -1} == ssh.service ]]
}
ssh-keyscan() { echo 'localhost ssh-ed25519 fixture'; }
ss() {
  if [[ $* == *established* ]]; then
    echo "0 0 [$local_addr]:22 [$peer_addr]:55555 users:((\"sshd\",pid=$$,fd=4))"
  fi
}
# UID путей пакета в user namespace не отображается в root.
filter_uid() { grep -Ev "^WARN: uid is 0 but '(/|/etc|/lib(/ufw(/ufw-init)?)?|/usr(/sbin(/ufw)?)?)' is owned by 65534$"; }
ufw() { command ufw "$@" 2> >(filter_uid >&2); }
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
  case $scenario in
    active-restricted) ufw allow from 192.0.2.0/24 to any port 22 proto tcp ;;
    active-openssh)
      printf '[OpenSSH]\ntitle=SSH\ndescription=SSH\nports=22/tcp\n' > /etc/ufw/applications.d/ssh
      ufw allow OpenSSH ;;
    *) ufw allow 22/tcp ;;
  esac
  if [[ $scenario == active-comment ]]; then ufw allow ispmanager comment 'admin  lab   profile'
  else ufw allow ispmanager; fi
  if [[ $scenario == active6 ]]; then
    ufw allow 8443/tcp comment admin
    ufw allow 8443/udp comment hy2
    ufw allow 21000/udp
  fi
  ufw --force enable
fi
snapshot() {
  ufw status verbose
  ufw show added
  iptables -S
  ip6tables -S
  sha256sum /etc/ufw/{*.init,*.rules,ufw.conf}
  if [[ -f /etc/ufw/applications.d/lab ]]; then sha256sum /etc/ufw/applications.d/*; fi
}
# Отказ на разных стадиях записи. Инъекции — внешнее состояние на границе
# worker/shell: даже при частичной записи shell не вправе менять его второй раз.
inject() {
  if [[ $scenario == active-rollback ]]; then
    ufw allow 24123/tcp comment 'admin' >/dev/null
    return
  fi
  ufw allow from "$peer_addr" to any port 22 proto tcp comment XKIT:ssh-fallback >/dev/null
  if [[ $scenario == inactive-partial ]]; then
    ufw allow from 0.0.0.0/0 to any port 24123 proto tcp comment XKIT:ssh >/dev/null
    return
  fi
  for port in 24123 80 443; do ufw allow "$port/tcp" comment XKIT:lab >/dev/null; done
  case $scenario in
    inactive-foreign) ufw allow 24123/tcp comment 'admin  policy' >/dev/null; return ;;
    inactive-extra) ufw allow 9999/tcp comment admin >/dev/null; return ;;
  esac
  ufw --force enable >/dev/null
  case $scenario in
    inactive-before-drop) iptables -I ufw-before-input -s 203.0.113.1 -j DROP ;;
    inactive-cut6) ip6tables -D ufw6-before-input -j ufw6-user-input ;;
    inactive-policy) iptables -P INPUT ACCEPT ;;
    inactive-shadow) iptables -I ufw-before-input -p tcp --dport 24123 -j DROP ;;
    inactive-late-loss) iptables -D ufw-user-input -p tcp --dport 443 -j ACCEPT ;;
    inactive-late-init) printf '\n# administrative changes\n' >> /etc/ufw/after.init ;;
    inactive-post) ufw allow from ::/0 to any port 443 proto tcp comment admin6 >/dev/null ;;
    inactive-live) ip6tables -D ufw6-user-input -p tcp --dport 24123 -j ACCEPT ;;
    inactive-mv) ufw allow 24123/tcp comment admin >/dev/null ;;
    inactive-raw) ip6tables -A ufw6-user-output -p tcp --dport 9999 -j DROP ;;
  esac
}
arm_id=abcdef1234567890abcdef12
panel() {
  echo "$*" >> events
  case $1 in
    ssh-preflight) [[ $* == "ssh-preflight 24123 $peer_addr" && $scenario != inactive-custom-* ]] ;;
    ssh-arm) cmp "$4" "$cfg" && grep -qx 'Port 24123' "$5" && [[ $6 == ssh.service ]] && echo "$arm_id" ;;
    ssh-bootstrap) [[ $* == "ssh-bootstrap 24123 $peer_addr $arm_id" && ! -s $cfg && ! -e reloads ]] ;;
    ssh-listen)
      [[ $# == 5 && $2 == 24123 && $3 == "$peer_addr" && $4 == "$arm_id" && ! -s $cfg && ! -e reloads ]]
      mv -fT "$5" "$cfg"
      systemctl reload ssh.service ;;
    ssh-activate)
      [[ $* == "ssh-activate 24123 $peer_addr $arm_id" && -e reloads ]]
      case $scenario in
        inactive-*|active-rollback) inject; snapshot > injected; return 1 ;;
        *) chmod 600 ssh_port ;;
      esac ;;
    ssh-abort) [[ $* == "ssh-abort 24123 $peer_addr $arm_id" && $scenario != inactive-disable-error ]] ;;
    *) return 1 ;;
  esac
}
snapshot > before
set +e
(set -e; source ./cleanup; source ./block) > output 2>&1
rc=$?
set -e
trap 'echo "Ошибка $scenario на строке $LINENO, rc=$rc"; filter_uid <output; if [[ -f events ]]; then cat events; fi' ERR
snapshot > after
case $scenario in
  inactive-custom-*|active-restricted)
    [[ $rc != 0 && ! -s $cfg && ! -e reloads && $(<events) == "ssh-preflight 24123 $peer_addr" ]]
    cmp before after ;;
  inactive-before|active-drift)
    [[ $rc != 0 && $(<reloads) == reload ]]
    grep -qx "ssh-abort 24123 $peer_addr $arm_id" events
    if grep -q '^ssh-activate' events; then exit 1; fi
    if [[ $scenario == inactive-before ]]; then grep -Fq "ufw allow 24123/tcp comment 'admin  policy'" after
    else grep -q 'ispmanager' output; fi ;;
  inactive-*|active-rollback)
    [[ $rc != 0 && $(<reloads) == reload && -s injected ]]
    cmp injected after
    grep -qx "ssh-abort 24123 $peer_addr $arm_id" events
    if [[ $scenario == inactive-disable-error ]]; then grep -q 'watchdog' output; fi ;;
  *)
    [[ $rc == 0 && $(<reloads) == reload ]]
    grep -qx 'Port 22' "$cfg"; grep -qx 'Port 24123' "$cfg"
    grep -qx "ssh-activate 24123 $peer_addr $arm_id" events
    cmp before after ;;
esac
echo "PASS: $scenario, installer preserves UFW (panel stub)"
LAB
done
exit "$failed"
