#!/usr/bin/env bash
# Только изолированный блок, без запуска install.sh, сети и системных служб.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
trap 'echo "FAIL: ${scenario:-extract}, строка $LINENO" >&2' ERR
awk '/^genSSHPort\(\)/ {copy=1} /^# MPTCP disable/ {exit} copy' install.sh > "$root/block"
grep -q '^genSSHPort()' "$root/block"
awk '/^TMP=\$\(mktemp -d\)/ {copy=1} /^# === проверка комплектов/ {exit} copy' install.sh > "$root/cleanup"
awk '/^echo .*XKIT Panel установлен/ {copy=1} copy' install.sh > "$root/banner"
grep -q 'Панель:' "$root/banner"
awk '/^# Fail2ban: bootstrap/ {copy=1} /^# === запуск/ {exit} copy' install.sh > "$root/bootstrap"
mkdir "$root/bin"
for cmd in awk cat chmod cmp cp cut grep mkdir mktemp mv rm seq sort tr sleep python3; do
  ln -s "$(command -v "$cmd")" "$root/bin/$cmd"
done
fixture() {
  scenario=$1
  isp_ports=1500/tcp
  case $scenario in
    active-isp-ssh) isp_ports=22/tcp ;;
    active-isp-range) isp_ports=24120:24125/tcp ;;
    active-isp-list) isp_ports=1500,24123/tcp ;;
    active-isp-malformed) isp_ports=70000/tcp ;;
    active-isp-proto) isp_ports=1500,1501 ;;
  esac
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
  # Подменяем нативную запись до исполнения блока, даже под root.
  sed -E -e '/^masterSSH(Active|Inactive)Write\(\) \{/,/^}/d' -e "s|/etc/ssh/sshd_config|$cfg|g" -e "s|/etc/default/ufw|$DATA_DIR/defaults|g" \
      -e "s|/etc/fail2ban|$DATA_DIR/f2b|g" "$root/block" "$root/bootstrap" > "$DATA_DIR/run"
  if grep -q 'ufw.frontend' "$DATA_DIR/run"; then exit 1; fi
}
SECRET=fixture-private XRAY_VER=test CREDS_READY=1
run_block() (
  PATH=$root/bin
  DOMAIN=vps.example.org
  F2B_FRESH=0 PANEL_VERIFIED=1 INSTALL_DIR=$DATA_DIR
  if [[ $scenario == jail* || $scenario == active-jail* ]]; then F2B_FRESH=1; fi
  SSH_CONNECTION='192.0.2.1 55555 192.0.2.10 22'
  case $scenario in
    custom|multiple|console|active-console|jail-single) unset SSH_CONNECTION ;;
    invalidIP) SSH_CONNECTION='0.0.0.0/0 12345 192.0.2.10 22' ;;
    active-v6|bind-\[*) SSH_CONNECTION='2001:db8::1 55555 2001:db8::10 22' ;;
  esac
  source "$root/cleanup"
  source "$DATA_DIR/run"
  case $scenario in
    stop) exit 37 ;;
    hup) kill -HUP "$BASHPID" ;;
  esac
  source "$root/banner"
)
check_access() {
  local port=$1 output=$DATA_DIR/output
  [[ $(grep -c 'ssh -p ' "$output") == 1 && $(grep -c 'SSH-порт:' "$output") == 1 ]] || {
    echo "FAIL: $scenario, SSH access missing or duplicated" >&2; exit 1; }
  grep -Fq "SSH-порт: $port" "$output"
  grep -Fq "ssh -p $port -o ControlPath=none пользователь@vps.example.org" "$output"
  grep -q 'проверен локально.*извне не проверялся' "$output"
  grep -q 'Не закрывайте текущую сессию.*втором терминале' "$output"
  if [[ $scenario == stop || $scenario == hup ]]; then
    if grep -Eq 'fixture-private|Панель:|установлен!' "$output"; then exit 1; fi
  else
    awk '/Панель:/ {banner=1} /SSH-порт:/ && !banner {exit 1}' "$output"
  fi
  if [[ $2 == moved ]]; then grep -q 'Новый SSH-порт:' "$output"
  else grep -q 'SSH-порт: .*без изменений' "$output"; fi
  if [[ $3 == fallback ]]; then grep -q 'Порт 22 оставлен для резерва' "$output"
  elif grep -q 'Порт 22 оставлен' "$output"; then exit 1; fi
}
sshd() {
  echo "sshd $*" >> "$log"
  if [[ $1 == -t ]]; then
    [[ $scenario != invalid && ( $scenario != candidate || $3 == "$cfg" ) ]]
    return
  fi
  if [[ $scenario == read-error ]]; then echo 'port 22'; return 1; fi
  if [[ $3 == "$cfg" ]] && grep -qx 'probe 24123' "$log"; then
    case $scenario in
      jail-late-error) return 1 ;;
      active-jail-late-change) echo 'port 24123'; return ;;
    esac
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
    reload|restart|daemon-reload)
      if [[ $scenario == active-rollback && $1 == reload ]]; then return 1; fi
      [[ ${scenario#socket-} != "$1" || ! -f $DATA_DIR/fired ]] || return 0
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
ss() {
  if [[ $* == *established* ]]; then
    local src sport dst port
    read -r src sport dst port <<< "${SSH_CONNECTION:-}"
    if [[ $scenario == active-stale || ( $scenario == active-disconnected && -f $DATA_DIR/probed ) ]]; then sport=44444; fi
    : > "$DATA_DIR/probed"
    printf '0 0 [%s]:%s [%s]:%s users:(("sshd",pid=%s,fd=4))\n' "$dst" "$port" "$src" "$sport" "$$"
  elif [[ $scenario == busy ]]; then echo LISTEN; fi
}
mv() {
  if [[ $scenario == foreign-mv && ${*: -1} == "$state" ]]; then
    echo admin > "$DATA_DIR/rule-24123"
  fi
  if [[ $scenario == *-mv && ${*: -1} == "$state" ]]; then return 1; fi
  command mv "$@"
}
# Оба представления UFW 0.36.2, включая формат профиля в status verbose.
active_rules() {
  local service=22/tcp source=192.0.2.1 scope='22/tcp' app=22/tcp
  case $scenario in
    active-isp*|active-extra*|active-wide|active-jail*|active-stale|active-console|active-mixed|active-conflict) source=Anywhere ;;
    active-bare) service=22; source=Anywhere; scope=22 ;;
    active-profile*) service=OpenSSH; source=Anywhere; scope='22/tcp (OpenSSH)'; app='22/tcp (OpenSSH (v6))' ;;
    active-cidr) source=192.0.2.0/24 ;;
    active-other) source=192.0.3.0/24 ;;
    active-v6) source=2001:db8::/64 ;;
  esac
  local isp=$isp_ports
  if [[ $1 == show ]]; then
    if [[ $source == Anywhere ]]; then echo "ufw allow $service"
    else echo "ufw allow from $source to any port 22 proto tcp"; fi
    echo "ufw allow 80/tcp comment 'owner'"
    echo 'ufw allow 443'
    case $scenario in
      activeUnknown) echo 'ufw deny in on eth0 to any port 443' ;;
      active-isp*|active-jail-isp) echo 'ufw allow ispmanager' ;;
      active-extra) echo 'ufw allow 3000/tcp'; echo 'ufw allow 1194/udp' ;;
      active-extra-bare) echo 'ufw allow 24123' ;;
      active-extra-tcp) echo 'ufw allow 24123/tcp' ;;
      active-mixed|active-profile-mixed) echo 'ufw allow from 192.0.2.1 to any port 22 proto tcp' ;;
    esac
  else
    if [[ $scenario == active-autoprofiles ]]; then echo 'New profiles: allow'; fi
    echo 'To Action From'
    echo '-- ------ ----'
    echo "$scope ALLOW IN $source"
    echo '80/tcp ALLOW IN Anywhere # owner'
    echo '443 ALLOW IN Anywhere'
    if [[ $source == Anywhere ]]; then
      if [[ $service == OpenSSH ]]; then echo "$app ALLOW IN Anywhere (v6)"
      else echo "$service (v6) ALLOW IN Anywhere (v6)"; fi
    fi
    echo '80/tcp (v6) ALLOW IN Anywhere (v6) # owner'
    echo '443 (v6) ALLOW IN Anywhere (v6)'
    case $scenario in
      active-mixed|active-profile-mixed) echo '22/tcp ALLOW IN 192.0.2.1' ;;
      active-conflict) echo '22/tcp DENY IN 192.0.2.1' ;;
      active-isp*|active-jail-isp)
        echo "$isp (ispmanager) ALLOW IN Anywhere"
        if [[ $scenario == active-isp-v6 ]]; then isp=1501/tcp; fi
        if [[ $scenario != active-isp-unpaired ]]; then echo "$isp (ispmanager (v6)) ALLOW IN Anywhere (v6)"; fi
        if [[ $scenario == active-isp-dup ]]; then echo "$isp (ispmanager) ALLOW IN Anywhere"; fi ;;
      active-extra) printf '%s ALLOW IN Anywhere\n' 3000/tcp 1194/udp
        printf '%s (v6) ALLOW IN Anywhere (v6)\n' 3000/tcp 1194/udp ;;
      active-extra-bare|active-extra-tcp)
        local other=24123
        if [[ $scenario == active-extra-tcp ]]; then other+=/tcp; fi
        printf '%s ALLOW IN Anywhere\n%s (v6) ALLOW IN Anywhere (v6)\n' "$other" "$other" ;;
    esac
  fi
  if [[ -f $DATA_DIR/$1 ]]; then cat "$DATA_DIR/$1"; fi
}
masterSSHActiveWrite() { shift 2; ufw "$@"; }
masterSSHInactiveWrite() {
  local op=$1 spec port
  local -a args
  shift
  if [[ $op == rollback || $op == partial ]]; then
    for spec in "$@"; do
      read -ra args <<< "$spec"
      port=${args[0]%/tcp}
      if [[ $port == from ]]; then port=${args[5]}; fi
      [[ $(<"$DATA_DIR/rule-$port") == "$spec" ]] || return 1
    done
    ufw --force disable || return 1
    op=delete
  fi
  [[ ! -e $DATA_DIR/enabled ]] || return 1
  if [[ $op == allow ]]; then echo writing; fi
  for spec in "$@"; do
    read -ra args <<< "$spec"
    port=${args[0]%/tcp}
    if [[ $port == from ]]; then port=${args[5]}; fi
    if [[ $op == delete ]]; then
      [[ -f $DATA_DIR/rule-$port ]] || continue
      [[ $(<"$DATA_DIR/rule-$port") == "$spec" ]] || return 1
      ufw delete allow "${args[@]:0:${#args[@]}-2}" || return 1
      rm "$DATA_DIR/rule-$port"
    else
      ufw allow "${args[@]}" || return 1
      echo "$spec" > "$DATA_DIR/rule-$port"
    fi
  done
  if [[ $op == allow ]]; then
    echo enabling
    ufw --force enable || return 1
    [[ $(ufw status) == 'Status: active' ]]
  fi
}
ufw() {
  echo "ufw $*" >> "$log"
  case $1 in
    app)
      local reported=$isp_ports
      case $* in
        'app info OpenSSH') reported=22/tcp ;;
        'app info ispmanager') ;;
        *) return 1 ;;
      esac
      case $scenario in
        active-isp-before) if grep -Fq "sshd -t -f $cfg.new." "$log"; then reported=1501/tcp; fi ;;
        active-isp-drift) if grep -qx 'reload ssh.service' "$log"; then reported=1501/tcp; fi ;;
        active-isp-other) reported=1500/udp ;;
        active-isp-missing) return 1 ;;
      esac
      printf 'Profile: %s\nTitle: test\nDescription: fixture\n\nPort:\n  %s\n' "$3" "$reported"
      if [[ $scenario == active-profile-other ]]; then echo '  2222/tcp'; fi ;;
    status) if [[ $scenario == active* || -f $DATA_DIR/enabled ]]; then
        echo 'Status: active'
        if [[ ${2:-} == verbose ]]; then echo 'Default: deny (incoming), allow (outgoing), disabled (routed)'; fi
        if [[ $scenario == active* ]]; then active_rules status; fi
      else echo 'Status: inactive'; fi ;;
    show) echo 'Added user rules (see ufw status for running firewall):'
      case $scenario in
        denied) echo 'ufw deny 22/tcp' ;;
        limited) echo 'ufw limit 24123/tcp' ;;
        webdeny) echo 'ufw deny 443/tcp' ;;
        owner) echo 'ufw allow 80/tcp' ;;
        owner8443) echo 'ufw allow 8443/tcp'; echo 'ufw allow 8443/udp' ;;
        active*) active_rules show ;;
      esac ;;
    --force) if [[ $2 == disable ]]; then rm -f "$DATA_DIR/enabled"; return; fi
      [[ $scenario != enable ]] || return 1
      if [[ $scenario != silent ]]; then : > "$DATA_DIR/enabled"; fi
      [[ $scenario != partial ]] ;;
    delete) rm -f "$DATA_DIR/show" "$DATA_DIR/status" ;;
    allow) if [[ $scenario == active* ]]; then
        if [[ $scenario == active-noop ]]; then return 0; fi
        local owner=${!#}
        if [[ $scenario == active-drift ]]; then owner=admin; fi
        echo "ufw allow from $3 to any port $7 proto tcp comment '$owner'" > "$DATA_DIR/show"
        echo "$7/tcp ALLOW IN $3 # $owner" > "$DATA_DIR/status"
        [[ $scenario != active-partial ]] || return 1
      fi
      [[ $scenario != firewall || $2 == from ]] && [[ $scenario != webfail || $2 != 443/tcp ]] ;;
  esac
}
sleep() { :; }
for bind in 192.0.2.10 '[2001:db8::10]'; do
  fixture "bind-$bind"
  expected_host=${bind#\[}; expected_host=${expected_host%\]}
  run_block > "$DATA_DIR/output"
  grep -qx "probe $(<"$state")" "$log"
  if [[ $bind == *:* ]]; then grep -q '^ufw allow from 2001:db8::1 to any port 22 proto tcp ' "$log"; fi
done
expected_host=127.0.0.1
for caseid in active-jail-isp jail-late-error active-jail-late-change jail-single active-jail active-jail-owner jail jail-empty jail-empty-dropin jail-owner jail-link jail-noop jail-error; do
  fixture "$caseid"
  echo 24123 > "$state"
  expected_ports=24123,22
  if [[ $caseid == jail-single ]]; then
    echo 'Port 24123' > "$cfg"
    expected_ports=24123
  fi
  mkdir -p "$DATA_DIR/f2b/jail.d"
  jail=$DATA_DIR/f2b/jail.d/xkit-sshd.local
  case $caseid in
    jail-owner|active-jail-owner) echo 'port = 24123' > "$jail" ;;
    jail-link) ln -s "$DATA_DIR/missing" "$jail" ;;
    jail-empty|jail-noop) rmdir "$DATA_DIR/f2b/jail.d" ;;
    jail-empty-dropin) ;;
    *) rm -rf "$DATA_DIR/f2b" ;;
  esac
  cat > "$DATA_DIR/xkit-panel" <<'MOCK'
#!/bin/bash
printf 'bootstrap %s %s %s\n' "$#" "$1" "$2" >> "${0%/*}/events"
[[ $1 == --bootstrap-fail2ban && ( $2 == 24123,22 || $2 == 24123 ) ]] || exit 1
dir=${0%/*}/f2b
[[ $dir != */jail-error/f2b ]] || exit 1
[[ $dir != */jail-noop/f2b ]] || exit 0
[[ ! -e $dir/jail.d/xkit-sshd.local && ! -L $dir/jail.d/xkit-sshd.local ]] || exit 0
mkdir -p "$dir/jail.d"
printf '[sshd]\nport = %s\n' "$2" > "$dir/jail.d/xkit-sshd.local"
MOCK
  chmod +x "$DATA_DIR/xkit-panel"
  fail2ban-client() { echo "client $*" >> "$log"; [[ $scenario != jail-error ]]; }
  run_block > "$DATA_DIR/output"
  if [[ $caseid == jail-single ]]; then check_access 24123 kept single
  else check_access 24123 moved fallback; fi
  actual=$(grep '^bootstrap ' "$log")
  if [[ $actual != "bootstrap 2 --bootstrap-fail2ban $expected_ports" ]]; then
    echo "FAIL: $caseid: $actual, ожидались порты $expected_ports" >&2
    exit 1
  fi
  if [[ $caseid == *-late-* ]]; then
    grep -qx 'reload ssh.service' "$log"
    grep -qx 'probe 24123' "$log"
    grep -qx 'Port 22' "$cfg"
  fi
  if [[ $caseid == jail || $caseid == active-jail || $caseid == active-jail-isp || $caseid == jail-empty* || $caseid == *-late-* || $caseid == jail-single ]]; then
    grep -qx "port = $expected_ports" "$jail"
    if grep -q '^client reload' "$log"; then exit 1; fi
  else
    case $caseid in
      jail-link) [[ -L $jail && ! -e $DATA_DIR/missing ]] ;;
      jail-noop|jail-error) [[ ! -e $jail ]] ;;
      *) grep -qx 'port = 24123' "$jail" ;;
    esac
    grep -q '^client reload' "$log" && exit 1
  fi
  unset -f fail2ban-client
done
fixture custom
printf 'Port 2222\n' > "$cfg"
run_block > "$DATA_DIR/output"
check_access 2222 kept single
[[ $(<"$state") == 2222 ]]
grep -Eq '^(reload|restart) ' "$log" && exit 1
for caseid in fresh socket; do
  fixture "$caseid"
  cp "$cfg" "$DATA_DIR/original"
  run_block > "$DATA_DIR/output"
  chosen=$(<"$state")
  check_access "$chosen" moved fallback
  grep -q '22.*только с текущего IP' "$DATA_DIR/output"
  [[ $chosen =~ ^[1-9][0-9]{4}$ && $chosen -le 65535 && $(stat -c %a "$state") == 600 ]]
  grep -qx "Port $chosen" "$cfg"
  grep -qx 'Port 22' "$cfg"
  tail -n +3 "$cfg" | cmp - "$DATA_DIR/original"
  if [[ $caseid == socket ]]; then grep -qx 'restart ssh.socket' "$log"; else grep -qx 'reload ssh.service' "$log"; fi
  awk -v p="$chosen" '/^probe / && $2==p {seen=1} /^ufw allow / && !seen {exit 1} END{if(!seen) exit 1}' "$log"
  grep -q '^ufw allow from 192.0.2.1 to any port 22 proto tcp ' "$log"
  grep -q '^ufw allow 22/tcp' "$log" && exit 1
  grep -q "^ufw allow $chosen/tcp " "$log"
  grep -Eq '^ufw allow 443/tcp comment XKIT:https-[[:alnum:]]{6}$' "$log"
  grep -Eq '^ufw allow 80/tcp comment XKIT:http-[[:alnum:]]{6}$' "$log"
  if grep -Eq '^ufw (allow|delete) (.* )?(8443(/tcp)?|[^ ]*/udp|udp)( |$)' "$log"; then echo 'FAIL unexpected 8443 or UDP rule'; exit 1; fi
  cp "$cfg" "$DATA_DIR/first"
  : > "$log"
  run_block > "$DATA_DIR/output"
  check_access "$chosen" kept fallback
  cmp "$cfg" "$DATA_DIR/first"
  [[ $(<"$state") == "$chosen" ]]
  grep -Eq '^(reload|restart) ' "$log" && exit 1
done
for bad in 443 8443 9999 10250 62789 65536; do
  fixture "saved-$bad"
  echo "$bad" > "$state"
  run_block > "$DATA_DIR/output"
  chosen=$(<"$state")
  ((chosen >= 10000 && chosen <= 65535 && chosen != 10250 && chosen != 62789))
done
for caseid in active-isp active-extra active-wide active-profile active active-cidr active-v6; do
  fixture "$caseid"
  ip=192.0.2.1
  if [[ $caseid == active-v6 ]]; then ip=2001:db8::1; fi
  run_block > "$DATA_DIR/output"
  chosen=$(<"$state")
  [[ $chosen != 22 ]]
  grep -qx "Port $chosen" "$cfg"
  grep -qx 'Port 22' "$cfg"
  grep -q "^ufw allow from $ip to any port $chosen proto tcp comment XKIT:ssh" "$log"
  [[ $(grep -Ec '^ufw (allow|delete|default|--force)' "$log") == 1 ]]
  check_access "$chosen" moved fallback
  grep -q "$chosen.*только с текущего IP" "$DATA_DIR/output"
  cp "$cfg" "$DATA_DIR/first"
  : > "$log"
  run_block > "$DATA_DIR/output"
  check_access "$chosen" kept fallback
  cmp "$cfg" "$DATA_DIR/first"
  [[ $(<"$state") == "$chosen" ]]
  grep -Eq '^(reload|restart|ufw (allow|delete|default|--force)) ' "$log" && exit 1
done
check_skipped() {
  fixture "$1"
  echo 24123 > "$state"
  cp "$cfg" "$DATA_DIR/original"
  run_block > "$DATA_DIR/output" 2> "$DATA_DIR/warning"
  check_access 22 kept single
  if grep -q 8443 "$DATA_DIR/warning"; then exit 1; fi
  cmp "$cfg" "$DATA_DIR/original"
  [[ $(<"$state") == 22 ]]
  if [[ $scenario == active-isp* ]]; then grep -qx 'ufw app info ispmanager' "$log"; fi
  grep -q '⚠️ .*UFW.*22' "$DATA_DIR/warning"
  if grep -Eq '^(daemon-reload|reload|restart|ufw (allow|default|--force|delete))' "$log"; then exit 1; fi
}
for reason in active-isp-ssh active-isp-range active-isp-list active-isp-malformed active-isp-proto active-isp-v6 active-isp-unpaired active-isp-dup active-isp-other active-isp-missing active-extra-bare active-extra-tcp; do
  check_skipped "$reason"
  case $reason in
    active-isp-ssh) grep -q 'ispmanager.*22' "$DATA_DIR/warning" ;;
    active-isp-list|active-isp-range|active-extra-*) grep -q '24123' "$DATA_DIR/warning" ;;
    active-isp-missing|active-isp-malformed|active-isp-proto) grep -q 'ispmanager' "$DATA_DIR/warning" ;;
  esac
done
for reason in active-autoprofiles activeUnknown active-conflict active-bare active-mixed active-profile-mixed active-profile-other active-other active-console active-stale; do
  check_skipped "$reason"
done
fixture multiple
printf 'Port 2022\nPort 25001\n' > "$cfg"
echo 25001 > "$state"
run_block > "$DATA_DIR/output"
check_access 25001 kept single
[[ $(<"$state") == 25001 ]]
grep -q '^ufw allow 2022/tcp ' "$log"
for reason in foreign-mv active-isp-before active-isp-drift read-error active-disconnected active-rollback fresh-mv active-noop active-partial active-drift active-mv partial webfail policy noIPv6 webdeny owner owner8443 ssh8443 console invalidIP silent busy socket-restart enable limited invalid candidate daemon-reload reload noSSH wrong lostOld denied firewall; do
  fixture "$reason"
  if [[ $reason == ssh8443 ]]; then printf 'Port 22\nPort 8443\n' > "$cfg"; fi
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
    foreign-mv)
      [[ -e $DATA_DIR/enabled && $(<"$DATA_DIR/rule-24123") == admin && -e $DATA_DIR/rule-22 ]]
      if grep -Eq '^ufw (--force disable|delete)' "$log"; then exit 1; fi ;;
    active-isp-before)
      grep -q 'ispmanager' "$DATA_DIR/output"
      if grep -Eq '^(daemon-reload|reload|restart|ufw (allow|delete|--force))' "$log"; then echo 'SSH changed despite profile drift'; exit 1; fi ;;
    active-isp-drift)
      [[ $(grep -cx 'reload ssh.service' "$log") == 2 ]]
      grep -q 'ispmanager' "$DATA_DIR/output"
      grep -Eq '^ufw (allow|delete|--force)' "$log" && exit 1 ;;
    active-rollback)
      backups=("$cfg".orig.*)
      cmp "${backups[0]}" "$DATA_DIR/original"
      grep -Fq "${backups[0]}" "$DATA_DIR/output"
      [[ $(grep -cx 'reload ssh.service' "$log") == 2 ]] ;;
    socket-restart) [[ $(grep -cx 'restart ssh.socket' "$log") == 2 ]] ;;
    reload|lostOld|wrong|noSSH) [[ $(grep -cx 'reload ssh.service' "$log") == 2 ]] ;;
    silent|enable|partial|fresh-mv)
      [[ ! -e $DATA_DIR/enabled ]]
      grep -qx 'ufw delete allow from 192.0.2.1 to any port 22 proto tcp' "$log"
      for p in 24123 80 443; do grep -qx "ufw delete allow $p/tcp" "$log"; done
      [[ $(grep -c '^ufw delete ' "$log") == 4 ]] ;;
    active-noop|active-drift)
      grep -q '^ufw allow from 192.0.2.1 to any port 24123 proto tcp ' "$log"
      grep -q '^ufw delete ' "$log" && exit 1
      if [[ $reason == active-drift ]]; then grep -q '# admin' "$DATA_DIR/status"; fi ;;
    active-mv|active-partial)
      [[ ! -e $DATA_DIR/show && ! -e $DATA_DIR/status ]]
      grep -qx 'ufw delete allow from 192.0.2.1 to any port 24123 proto tcp' "$log"
      [[ $(grep -c '^ufw delete ' "$log") == 1 ]]
      grep -q '^ufw --force' "$log" && exit 1 ;;
    webfail)
      grep -Eq '^ufw allow 443/tcp comment XKIT:https-[[:alnum:]]{6}$' "$log"
      grep -qx 'ufw delete allow from 192.0.2.1 to any port 22 proto tcp' "$log"
      for p in 24123 80; do grep -qx "ufw delete allow $p/tcp" "$log"; done
      [[ $(grep -c '^ufw delete ' "$log") == 3 ]] ;;
    firewall) grep -qx 'ufw delete allow from 192.0.2.1 to any port 22 proto tcp' "$log" ;;
    *) grep -Eq '^ufw (allow|delete|--force)' "$log" && exit 1 ;;
  esac
  if grep -q '^ufw default' "$log"; then exit 1; fi
done
for caseid in stop hup; do
  fixture "$caseid"
  rc=0
  run_block > "$DATA_DIR/output" 2>&1 || rc=$?
  if [[ $caseid == stop ]]; then [[ $rc == 37 ]]; else [[ $rc == 129 ]]; fi
  check_access "$(<"$state")" moved fallback
done
echo 'PASS SSH access once: migrated, unchanged, fallback, exit and HUP'
echo 'master SSH: OK'