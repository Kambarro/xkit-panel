#!/usr/bin/env bash
# Только изолированный блок, без запуска install.sh, сети и системных служб.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
trap 'echo "FAIL: ${scenario:-extract}, строка $LINENO" >&2' ERR
awk '/^genSSHPort\(\)/ {copy=1} /^# MPTCP disable/ {exit} copy' install.sh > "$root/block"
grep -q '^genSSHPort()' "$root/block"
awk '/^# Fail2ban: bootstrap/ {copy=1} /^# === запуск/ {exit} copy' install.sh > "$root/bootstrap"
mkdir "$root/bin"
for cmd in awk cat chmod cmp cp grep mkdir mktemp mv rm seq sort tr sleep python3; do
  ln -s "$(command -v "$cmd")" "$root/bin/$cmd"
done
fixture() {
  scenario=$1
  DATA_DIR=$root/$1
  mkdir "$DATA_DIR"
  cfg=$DATA_DIR/sshd_config
  state=$DATA_DIR/ssh_port
  log=$DATA_DIR/events
  : > "$log"
  printf 'PermitRootLogin no\nPasswordAuthentication no\nMatch User guest\n  DisableForwarding yes\n' > "$cfg"
  printf 'IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n' > "$DATA_DIR/defaults"
  if [[ $scenario == policy ]]; then echo 'DEFAULT_OUTPUT_POLICY="DROP"' >> "$DATA_DIR/defaults"; fi
  if [[ $scenario == noIPv6 ]]; then echo 'IPV6=no' >> "$DATA_DIR/defaults"; fi
  sed -e "s|/etc/ssh/sshd_config|$cfg|g" -e "s|/etc/default/ufw|$DATA_DIR/defaults|g" \
      -e "s|/etc/fail2ban|$DATA_DIR/f2b|g" "$root/block" "$root/bootstrap" > "$DATA_DIR/run"
}
run_block() (
  PATH=$root/bin
  F2B_FRESH=0 PANEL_VERIFIED=1 INSTALL_DIR=$DATA_DIR
  if [[ $scenario == jail* ]]; then F2B_FRESH=1; fi
  SSH_CONNECTION='192.0.2.1 55555 192.0.2.10 22'
  case $scenario in
    custom|multiple|console) unset SSH_CONNECTION ;;
    invalidIP) SSH_CONNECTION='0.0.0.0/0 12345 192.0.2.10 22' ;;
    bind-\[*) SSH_CONNECTION='2001:db8::1 55555 2001:db8::10 22' ;;
  esac
  source "$DATA_DIR/run"
)
sshd() {
  echo "sshd $*" >> "$log"
  if [[ $1 == -t ]]; then
    [[ $scenario != invalid && ( $scenario != candidate || $3 == "$cfg" ) ]]
    return
  fi
  awk 'tolower($1)=="port" {print "port",$2; found=1} END{if(!found) print "port 22"}' "$3"
  if [[ $scenario == bind* ]]; then
    awk -v addr="$bind" '/^Port / {print "listenaddress",addr":"$2; found=1} END{if(!found) print "listenaddress",addr":22"}' "$3"
  fi
}
systemctl() {
  echo "$*" >> "$log"
  case $1 in
    is-active) [[ ${*: -1} == ssh.service || ( $scenario == socket* && ${*: -1} == ssh.socket ) ]] ;;
    reload|restart|daemon-reload) [[ ${scenario#socket-} != "$1" || ! -f $DATA_DIR/fired ]] || return 0
      if [[ ${scenario#socket-} == "$1" ]]; then : > "$DATA_DIR/fired"; return 1; fi ;;
    *) return 1 ;;
  esac
}
ssh-keyscan() {
  [[ ${*: -1} == "$expected_host" ]] || return 1
  while [[ $1 != -p ]]; do shift; done
  echo "probe $2" >> "$log"
  if [[ $scenario == noSSH && $2 != 22 ]]; then return 1; fi
  if [[ $scenario == lostOld && $2 == 22 ]] && grep -q '^Port ' "$cfg"; then return 1; fi
  echo "localhost ssh-ed25519 fixture-$([[ $scenario == wrong && $2 != 22 ]] && echo other || echo local)"
}
ss() { if [[ $scenario == busy ]]; then echo LISTEN; fi; }
mv() {
  if [[ $scenario == *-mv && ${*: -1} == "$state" ]]; then return 1; fi
  command mv "$@"
}
ufw() {
  echo "ufw $*" >> "$log"
  case $1 in
    status) if [[ $scenario == active* || -f $DATA_DIR/enabled ]]; then
        echo 'Status: active'
        if [[ ${2:-} == verbose ]]; then echo 'Default: deny (incoming), allow (outgoing), disabled (routed)'; fi
      else echo 'Status: inactive'; fi ;;
    show) echo 'Added user rules (see ufw status for running firewall):'
      case $scenario in
        denied) echo 'ufw deny 22/tcp' ;;
        limited) echo 'ufw limit 24123/tcp' ;;
        webdeny) echo 'ufw deny 443/tcp' ;;
        owner) echo 'ufw allow 80/tcp' ;;
        active*)
          if [[ $scenario != active-wide-* ]]; then echo 'ufw allow from 192.0.2.1 to any port 22 proto tcp'; fi
          if [[ $scenario == active-*-rule ]]; then echo "ufw allow $rule comment 'owner'"; fi
          echo "ufw allow 80/tcp comment 'owner'"
          if [[ $scenario == activeUnknown ]]; then echo 'ufw deny in on eth0 to any port 443'; fi ;;
      esac ;;
    --force) if [[ $2 == disable ]]; then rm -f "$DATA_DIR/enabled"; return; fi
      [[ $scenario != enable ]] || return 1
      if [[ $scenario != silent ]]; then : > "$DATA_DIR/enabled"; fi
      [[ $scenario != partial ]] ;;
    allow) [[ $scenario != firewall || $2 == from ]] && [[ $scenario != webfail || $2 != 8443/tcp ]] ;;
  esac
}
sleep() { :; }
for bind in 192.0.2.10 '[2001:db8::10]'; do
  fixture "bind-$bind"
  expected_host=${bind#\[}; expected_host=${expected_host%\]}
  run_block
  grep -qx "probe $(<"$state")" "$log"
  if [[ $bind == *:* ]]; then grep -q '^ufw allow from 2001:db8::1 to any port 22 proto tcp ' "$log"; fi
done
expected_host=127.0.0.1
for caseid in jail jail-empty jail-empty-dropin jail-owner jail-link jail-noop jail-error; do
  fixture "$caseid"
  echo 24123 > "$state"
  mkdir -p "$DATA_DIR/f2b/jail.d"
  jail=$DATA_DIR/f2b/jail.d/xkit-sshd.local
  case $caseid in
    jail-owner) echo 'port = 24123' > "$jail" ;;
    jail-link) ln -s "$DATA_DIR/missing" "$jail" ;;
    jail-empty|jail-noop) rmdir "$DATA_DIR/f2b/jail.d" ;;
    jail-empty-dropin) ;;
    *) rm -rf "$DATA_DIR/f2b" ;;
  esac
  cat > "$DATA_DIR/xkit-panel" <<'MOCK'
#!/bin/bash
[[ $1 == --bootstrap-fail2ban && $2 == 24123 ]] || exit 1
dir=${0%/*}/f2b
[[ $dir != */jail-noop/f2b ]] || exit 0
[[ ! -e $dir/jail.d/xkit-sshd.local && ! -L $dir/jail.d/xkit-sshd.local ]] || exit 0
mkdir -p "$dir/jail.d"
printf '[sshd]\nport = %s\n' "$2" > "$dir/jail.d/xkit-sshd.local"
MOCK
  chmod +x "$DATA_DIR/xkit-panel"
  fail2ban-client() { echo "client $*" >> "$log"; [[ $scenario != jail-error ]]; }
  run_block
  if [[ $caseid == jail || $caseid == jail-empty* ]]; then
    grep -qx 'port = 24123,22' "$jail"
    grep -qx 'client reload sshd' "$log"
  else
    case $caseid in
      jail-link) [[ -L $jail && ! -e $DATA_DIR/missing ]] ;;
      jail-noop) [[ ! -e $jail ]] ;;
      *) grep -qx 'port = 24123' "$jail" ;;
    esac
    grep -q '^client reload' "$log" && exit 1
  fi
  unset -f fail2ban-client
done
fixture custom
printf 'Port 2222\n' > "$cfg"
run_block
[[ $(<"$state") == 2222 ]]
grep -Eq '^(reload|restart) ' "$log" && exit 1
for caseid in fresh socket; do
  fixture "$caseid"
  cp "$cfg" "$DATA_DIR/original"
  run_block
  chosen=$(<"$state")
  [[ $chosen =~ ^[1-9][0-9]{4}$ && $chosen -le 65535 && $(stat -c %a "$state") == 600 ]]
  grep -qx "Port $chosen" "$cfg"
  grep -qx 'Port 22' "$cfg"
  tail -n +3 "$cfg" | cmp - "$DATA_DIR/original"
  if [[ $caseid == socket ]]; then grep -qx 'restart ssh.socket' "$log"; else grep -qx 'reload ssh.service' "$log"; fi
  awk -v p="$chosen" '/^probe / && $2==p {seen=1} /^ufw allow / && !seen {exit 1} END{if(!seen) exit 1}' "$log"
  grep -q '^ufw allow from 192.0.2.1 to any port 22 proto tcp ' "$log"
  grep -q '^ufw allow 22/tcp' "$log" && exit 1
  grep -q "^ufw allow $chosen/tcp " "$log"
  cp "$cfg" "$DATA_DIR/first"
  : > "$log"
  run_block
  cmp "$cfg" "$DATA_DIR/first"
  [[ $(<"$state") == "$chosen" ]]
  grep -Eq '^(reload|restart) ' "$log" && exit 1
done
for bad in 443 8443 9999 10250 62789 65536; do
  fixture "saved-$bad"
  echo "$bad" > "$state"
  run_block
  chosen=$(<"$state")
  ((chosen >= 10000 && chosen <= 65535 && chosen != 10250 && chosen != 62789))
done
fixture active
echo 24123 > "$state"
run_block
[[ $(<"$state") == 24123 ]]
grep -Eq '^ufw (allow 22/tcp|default|--force)' "$log" && exit 1
grep -q '^ufw allow from 192.0.2.1 to any port 24123 proto tcp ' "$log"
grep -q '^ufw allow 24123/tcp' "$log" && exit 1
grep -q '^ufw allow 80/tcp' "$log" && exit 1
for p in 443 8443; do grep -q "^ufw allow $p/tcp " "$log"; done
check_skipped() {
  fixture "$1"
  cp "$cfg" "$DATA_DIR/original"
  run_block 2> "$DATA_DIR/warning"
  cmp "$cfg" "$DATA_DIR/original"
  [[ $(<"$state") == 22 ]]
  grep -q '⚠️ .*UFW.*22' "$DATA_DIR/warning"
  if grep -Eq '^(daemon-reload|reload|restart|ufw (allow|default|--force|delete))' "$log"; then exit 1; fi
}
check_skipped activeUnknown
for rule in 22/tcp 22 OpenSSH; do
  check_skipped "active-wide-${rule//\//-}-rule"
  check_skipped "active-mixed-${rule//\//-}-rule"
done
fixture multiple
printf 'Port 2022\nPort 25001\n' > "$cfg"
echo 25001 > "$state"
run_block
[[ $(<"$state") == 25001 ]]
grep -q '^ufw allow 2022/tcp ' "$log"
for reason in fresh-mv active-mv partial webfail policy noIPv6 webdeny owner console invalidIP silent busy socket-restart enable limited invalid candidate daemon-reload reload noSSH wrong lostOld denied firewall; do
  fixture "$reason"
  cp "$cfg" "$DATA_DIR/original"
  echo 24123 > "$state"
  trap - ERR
  set +e
  (set -e; run_block) > "$DATA_DIR/output" 2>&1
  rc=$?
  set -e
  trap 'echo "FAIL: $scenario, строка $LINENO" >&2' ERR
  if [[ $rc == 0 ]]; then echo "unexpected success: $reason"; exit 1; fi
  cmp "$cfg" "$DATA_DIR/original"
  [[ $(<"$state") == 24123 ]]
  grep -q 'SSH-порт:' "$DATA_DIR/output" && exit 1
  case $reason in
    socket-restart) [[ $(grep -cx 'restart ssh.socket' "$log") == 2 ]] ;;
    reload|lostOld|wrong|noSSH) [[ $(grep -cx 'reload ssh.service' "$log") == 2 ]] ;;
    silent|enable|partial|fresh-mv)
      [[ ! -e $DATA_DIR/enabled ]]
      grep -qx 'ufw delete allow from 192.0.2.1 to any port 22 proto tcp' "$log"
      for p in 24123 80 443 8443; do grep -qx "ufw delete allow $p/tcp" "$log"; done
      [[ $(grep -c '^ufw delete ' "$log") == 5 ]] ;;
    active-mv)
      grep -qx 'ufw delete allow from 192.0.2.1 to any port 24123 proto tcp' "$log"
      for p in 443 8443; do grep -qx "ufw delete allow $p/tcp" "$log"; done
      [[ $(grep -c '^ufw delete ' "$log") == 3 ]]
      grep -q '^ufw --force' "$log" && exit 1 ;;
    webfail)
      for p in 24123 80 443; do grep -qx "ufw delete allow $p/tcp" "$log"; done
      [[ $(grep -c '^ufw delete ' "$log") == 4 ]] ;;
    firewall) grep -qx 'ufw delete allow from 192.0.2.1 to any port 22 proto tcp' "$log" ;;
    *) grep -Eq '^ufw (allow|delete|--force)' "$log" && exit 1 ;;
  esac
  if grep -q '^ufw default' "$log"; then exit 1; fi
done
echo 'master SSH: OK'
