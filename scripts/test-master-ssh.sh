#!/usr/bin/env bash
# Только изолированный блок, без запуска install.sh, сети и системных служб.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
trap 'echo "FAIL: ${scenario:-extract}, строка $LINENO" >&2' ERR
awk '/^# === SSH HARDENING/ {copy=1} /^# MPTCP disable/ {exit} copy' install.sh > "$root/block"
grep -q '^genSSHPort()' "$root/block"
awk '/^TMP=\$\(mktemp -d\)/ {copy=1} /^# === проверка комплектов/ {exit} copy' install.sh > "$root/cleanup"
awk '/^echo .*XKIT Panel установлен/ {copy=1} copy' install.sh > "$root/banner"
grep -q 'Панель:' "$root/banner"
awk '/^# Fail2ban: bootstrap/ {copy=1} /^# === запуск/ {exit} copy' install.sh > "$root/bootstrap"
mkdir "$root/bin"
for cmd in awk cat chmod cmp cp cut grep mkdir mktemp mv rm seq sort tr stat sleep python3; do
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
  sed -e "s|/etc/ssh/sshd_config|$cfg|g" -e "s|/etc/default/ufw|$DATA_DIR/defaults|g" \
      "$root/block" "$root/bootstrap" > "$DATA_DIR/run"
  if grep -q 'ufw.frontend' "$DATA_DIR/run"; then echo 'FAIL: shell still owns UFW writer'; exit 1; fi
}
SECRET=fixture-private XRAY_VER=test CREDS_READY=1
run_block() (
  PATH=$root/bin
  DOMAIN=vps.example.org
  F2B_FRESH=1 PANEL_VERIFIED=1 INSTALL_DIR=$DATA_DIR DEV_PANEL=panel RESTORE_ARCHIVE=
  if [[ $scenario == *main-* ]]; then DEV_PANEL=''; fi
  if [[ $scenario == repeat* || $scenario == restore* ]]; then F2B_FRESH=0; fi
  if [[ $scenario == restore* ]]; then RESTORE_ARCHIVE=archive; fi
  if [[ $scenario == unverified ]]; then PANEL_VERIFIED=0; fi
  SSH_CONNECTION='192.0.2.1 55555 192.0.2.10 22'
  case $scenario in
    custom|multiple|console|active-console|jail-single) unset SSH_CONNECTION ;;
    invalidIP) SSH_CONNECTION='0.0.0.0/0 12345 192.0.2.10 22' ;;
    active-v6|active-wide-v6|bind-\[*) SSH_CONNECTION='2001:db8::1 55555 2001:db8::10 22' ;;
  esac
  if [[ -f $DATA_DIR/repeat ]]; then F2B_FRESH=0; SSH_CONNECTION='198.51.100.2 55555 192.0.2.10 22'; fi
  if [[ $scenario == *-no-ufw ]]; then unset -f ufw; fi
  apt-get() { echo "apt $*" >> "$log"; return 1; }
  installer_pid=$BASHPID
  cp "$cfg" "$DATA_DIR/original"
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
  if [[ $2 == moved ]]; then
    grep -q 'Новый SSH-порт: .*подтверждён' "$output"
    grep -q 'основной порт.*IPv4 и IPv6.*22.*только с IP' "$output"
    grep -q 'Fail2ban:.*обоих.*проверена' "$output"
    if grep -q 'извне не проверялся' "$output"; then exit 1; fi
  else
    grep -q 'SSH-порт: .*без изменений' "$output"
    grep -q 'проверен локально.*извне не проверялся' "$output"
    grep -q 'Не закрывайте текущую сессию.*втором терминале' "$output"
    if [[ $3 == fallback ]]; then grep -q 'Порт 22 оставлен для резерва' "$output"
    elif grep -q 'Порт 22 оставлен' "$output"; then exit 1; fi
  fi
  if [[ $scenario == stop || $scenario == hup ]]; then
    if grep -Eq 'fixture-private|Панель:|установлен!' "$output"; then exit 1; fi
  else
    awk '/Панель:/ {banner=1} /SSH-порт:/ && !banner {exit 1}' "$output"
  fi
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
  if [[ $scenario == late-invalid ]] && grep -q '^cli ssh-bootstrap' "$log"; then return 1; fi
  if [[ $scenario == bind* ]]; then
    awk -v addr="$bind" '/^Port / {print "listenaddress",addr":"$2; found=1} END{if(!found) print "listenaddress",addr":22"}' "$3"
  fi
}
systemctl() {
  echo "$*" >> "$log"
  case $1 in
    is-active) [[ ${*: -1} == ssh.service || ( $scenario == socket* && ${*: -1} == ssh.socket ) ]] ;;
    reload|restart|daemon-reload)
      [[ ${FUNCNAME[1]} == panel ]] || { echo 'FAIL: shell reload' >&2; exit 93; }
      if [[ $scenario == active-rollback && $1 == reload ]]; then return 1; fi
      if [[ $scenario == hup-reload && $1 == reload ]]; then kill -HUP "$installer_pid"; fi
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
    if [[ -f $DATA_DIR/disconnected || $scenario == stale || $scenario == active-stale || ( $scenario == active-disconnected && -f $DATA_DIR/probed ) ]]; then sport=44444; fi
    : > "$DATA_DIR/probed"
    printf '0 0 [%s]:%s [%s]:%s users:(("sshd",pid=%s,fd=4))\n' "$dst" "$port" "$src" "$sport" "$$"
  elif [[ $scenario == busy || ( $scenario == late-busy && -f $DATA_DIR/candidate ) ]]; then echo LISTEN; fi
}
mv() {
  if [[ ${*: -1} == "$cfg" ]]; then
    [[ ${FUNCNAME[1]} == panel ]] || { echo 'FAIL: shell config change' >&2; exit 93; }
    echo 'apply config' >> "$log"
    [[ $scenario != config-mv ]] || return 1
  fi
  command mv "$@"
}
# Оба представления UFW 0.36.2, включая формат профиля в status verbose.
active_rules() {
  local service=22/tcp source=192.0.2.1 scope='22/tcp' app=22/tcp
  case $scenario in
    active-isp*|active-extra*|active-wide*|active-jail*|active-stale|active-console|active-mixed|active-conflict|active-main-*|active-rollback|active-drift|active-partial|active-mv|active-noop) source=Anywhere ;;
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
        active-isp-before) if grep -Fq "sshd -t -f $cfg.xkit." "$log"; then reported=1501/tcp; fi ;;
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
    *) echo 'FAIL: shell must not write UFW' >&2; exit 93 ;;
  esac
}
sleep() { :; }
# Заглушка протокола панели. Тестирует только решения shell, не защиту и не откат worker.
arm_id=1234567890abcdefabcdef12
panel() {
  echo "cli $*" >> "$log"
  local addr=${SSH_CONNECTION:-} unit_want=ssh.service
  addr=${addr%% *}
  if [[ $scenario == socket* ]]; then unit_want=ssh.socket; fi
  case $1 in
    ssh-preflight)
      [[ $# == 3 && $3 == "$addr" && $scenario != preflight ]] ;;
    ssh-arm)
      [[ $# == 6 && $3 == "$addr" && $6 == "$unit_want" && $scenario != arm ]] || return 1
      cmp "$4" "$cfg" && cmp "$4" "$DATA_DIR/original" || return 1
      grep -qx "Port $2" "$5" && grep -qx 'Port 22' "$5" || return 1
      cp "$5" "$DATA_DIR/candidate"
      if [[ $scenario == bad-owner ]]; then echo invalid; return; fi
      echo "$arm_id"
      if [[ $scenario == hup-arm-fail ]]; then kill -HUP "$installer_pid"; return 1; fi
      if [[ $scenario == hup-arm ]]; then kill -HUP "$installer_pid"; fi ;;
    ssh-bootstrap|--bootstrap-fail2ban)
      if [[ $1 == ssh-bootstrap ]]; then
        [[ $# == 4 && $3 == "$addr" && $4 == "$arm_id" ]] || return 1
      else
        [[ $# == 2 ]] || return 1
      fi
      if [[ -f $DATA_DIR/candidate ]]; then cmp "$cfg" "$DATA_DIR/original" || return 1; fi
      if [[ $scenario == drift-config ]]; then echo '# admin' >> "$cfg"; fi
      if [[ $scenario == drift-session ]]; then : > "$DATA_DIR/disconnected"; fi
      if [[ $scenario == drift-acl ]]; then : > "$DATA_DIR/enabled"; fi
      if [[ $scenario == hup-jail ]]; then kill -HUP "$installer_pid"; fi
      if [[ $scenario == jail* || $scenario == active-jail* ]]; then "$DATA_DIR/xkit-panel" "$@"; fi ;;
    ssh-listen)
      [[ $# == 5 && $3 == "$addr" && $4 == "$arm_id" && $scenario != listen-refused ]] || return 1
      cmp "$5" "$DATA_DIR/candidate" && cmp "$cfg" "$DATA_DIR/original" || return 1
      mv -fT "$5" "$cfg" || return 1
      systemctl daemon-reload || return 1
      if [[ $unit_want == *.socket ]]; then systemctl restart "$unit_want"; else systemctl reload "$unit_want"; fi ;;
    ssh-activate)
      [[ $# == 4 && $3 == "$addr" && $4 == "$arm_id" ]] || return 1
      cmp "$cfg" "$DATA_DIR/candidate"
      case $scenario in
        hup-activate) kill -HUP "$installer_pid"; return 1 ;;
        activate|active-partial|active-noop|active-drift|active-mv|partial|webfail|firewall|silent|enable|fresh-mv|foreign-mv|abort-failed) return 1 ;;
        wrong-port) echo 22 > "$state"; return ;;
        wrong-mode) chmod 644 "$state"; return ;;
      esac
      printf '%s\n' "$2" > "$state"; chmod 600 "$state" ;;
    ssh-abort)
      [[ $# == 4 && $3 == "$addr" && $4 == "$arm_id" && $scenario != abort-failed ]] || return 1
      # Не имитируем восстановление SSH в CLI: тест обнаружит второй откат в shell.
      ;;
    *) return 1 ;;
  esac
}
expected_host=127.0.0.1
reject() {
  local rc
  trap - ERR
  set +e
  (set -e; run_block) > "$DATA_DIR/output" 2>&1
  rc=$?
  set -e
  trap 'echo "FAIL: $scenario, строка $LINENO" >&2' ERR
  if [[ $rc == 0 ]]; then echo "unexpected success: $scenario"; cat "$log"; exit 1; fi
  if grep -Eq 'SSH-порт:|защита обоих .*проверена|Панель:|fixture-private' "$DATA_DIR/output"; then exit 1; fi
  if grep -Eq '^ufw (allow|--force|default|delete)' "$log"; then exit 1; fi
  if [[ $1 == before ]]; then
    cmp "$cfg" "$DATA_DIR/original"
    if grep -Eq '^cli (ssh-abort|--bootstrap|ssh-bootstrap|ssh-listen|ssh-activate)|^(apply|daemon-reload|reload|restart)' "$log"; then exit 1; fi
  else
    [[ $(grep -cx "cli ssh-abort 24123 192.0.2.1 $arm_id" "$log") == 1 ]]
    [[ $(grep -c '^apply config' "$log") -le 1 && $(grep -Ec '^(reload|restart) ' "$log") -le 1 ]]
    if [[ $1 == applied ]]; then cmp "$cfg" "$DATA_DIR/candidate"
    elif [[ $scenario == drift-config ]]; then grep -qx '# admin' "$cfg"
    else cmp "$cfg" "$DATA_DIR/original"; fi
  fi
}
for reason in active active-cidr active-v6 active-other active-isp-ssh active-isp-range active-isp-list active-isp-malformed active-isp-proto active-isp-v6 active-isp-unpaired active-isp-dup active-isp-other active-isp-missing active-extra-bare active-extra-tcp active-autoprofiles activeUnknown active-conflict active-bare active-mixed active-profile-mixed active-profile-other active-console active-stale active-isp-before active-disconnected read-error policy noIPv6 webdeny owner owner8443 ssh8443 console invalidIP busy limited invalid candidate denied stale preflight unverified arm; do
  fixture "$reason"
  if [[ $reason == ssh8443 ]]; then printf 'Port 22\nPort 8443\n' > "$cfg"; fi
  echo 24123 > "$state"
  reject before
  [[ $(<"$state") == 24123 ]]
  if [[ $scenario != arm ]] && grep -q '^cli ssh-arm' "$log"; then exit 1; fi
  case $reason in
    active-isp-ssh) grep -q 'ispmanager.*22' "$DATA_DIR/output" ;;
    active-isp-list|active-isp-range|active-extra-*) grep -q '24123' "$DATA_DIR/output" ;;
    active-isp-before|active-isp-missing|active-isp-malformed|active-isp-proto) grep -q 'ispmanager' "$DATA_DIR/output" ;;
    stale|active-stale|console|active-console|unverified) if grep -q '^cli ' "$log"; then exit 1; fi ;;
    preflight) grep -qx 'cli ssh-preflight 24123 192.0.2.1' "$log" ;;
    arm) grep -q '^cli ssh-arm' "$log" ;;
  esac
done
echo 'PASS: no writes before arm (session, UFW, profiles, candidate, CLI refusal)'
fixture bad-owner
echo 24123 > "$state"
reject before
for reason in late-invalid late-busy hup-arm-fail hup-arm hup-jail drift-config drift-acl drift-session config-mv listen-refused; do
  fixture "$reason"
  echo 24123 > "$state"
  reject armed
  if grep -Eq '^cli ssh-activate|^daemon-reload' "$log"; then exit 1; fi
done
for reason in active-isp-drift active-rollback socket-restart daemon-reload reload noSSH wrong lostOld hup-reload hup-activate activate abort-failed wrong-port wrong-mode foreign-mv fresh-mv active-noop active-partial active-drift active-mv partial webfail silent enable firewall; do
  fixture "$reason"
  echo 24123 > "$state"
  reject applied
  case $reason in
    active-isp-drift|active-rollback|socket-restart|daemon-reload|reload|noSSH|wrong|lostOld|hup-reload)
      if grep -q '^cli ssh-activate' "$log"; then exit 1; fi ;;
    *) grep -qx "cli ssh-activate 24123 192.0.2.1 $arm_id" "$log" ;;
  esac
  if [[ $reason == abort-failed ]]; then grep -q 'доступ.*watchdog' "$DATA_DIR/output"; fi
done
echo 'PASS: CLI abort only on lost listener, failed activation, drift, signal and unconfirmed rollback'
fixture transaction
echo 24123 > "$state"
cp "$cfg" "$DATA_DIR/original"
run_block > "$DATA_DIR/output"
[[ $(awk '/^cli / {print $2}' "$log") == $'ssh-preflight\nssh-arm\nssh-bootstrap\nssh-listen\nssh-activate' ]] || {
  echo 'FAIL: expected preflight, arm, Fail2ban before publication, activation after both listeners' >&2
  cat "$log" >&2; exit 1; }
echo 'PASS: SSH installer CLI order (stub)'
# MAIN 2.1.3: незнакомая подкоманда может запустить сервер. Только известные флаги.
for mode in old malformed dirty prerelease wrong-channel next; do
  for prefix in '' active-; do
    fixture "${prefix}main-$mode"
    cp "$cfg" "$DATA_DIR/original"
    echo 24123 > "$state"
    cat > "$DATA_DIR/xkit-panel" <<'MAIN'
#!/bin/bash
set -eu
base=${0%/*}
echo "main $*" >> "$base/events"
if [[ $1 == --build-info ]]; then
  version=2.1.3 channel=main dirty=false
  case $base in
    *malformed) version=2.1.04 ;;
    *dirty) version=2.1.4 dirty=true ;;
    *prerelease) version=2.1.4-dev.5 ;;
    *wrong-channel) channel=dev version=2.1.4 ;;
    *next) version=2.1.4 ;;
  esac
  printf '{"version":"%s","channel":"%s","dirty":%s,"protocol":1,"commit":"0123456789abcdef0123456789abcdef01234567"}\n' "$version" "$channel" "$dirty"
  exit
fi
if [[ $base != *next ]]; then [[ $* == '--bootstrap-fail2ban 22' ]]; exit; fi
case $1 in
  ssh-arm) echo 1234567890abcdefabcdef12 ;;
  ssh-preflight|ssh-bootstrap) exit 0 ;;
  ssh-listen) mv -fT "$5" "$base/sshd_config" ;;
  ssh-activate) printf '%s\n' "$2" > "$base/ssh_port"; chmod 600 "$base/ssh_port" ;;
  *) exit 98 ;;
esac
MAIN
    chmod +x "$DATA_DIR/xkit-panel"
    run_block > "$DATA_DIR/output" 2>&1
    if [[ $mode == next ]]; then
      grep -qx 'main ssh-preflight 24123 192.0.2.1' "$log"
      grep -qx "main ssh-activate 24123 192.0.2.1 $arm_id" "$log"
      grep -qx 'Port 24123' "$cfg"
    else
      grep -qx 'main --build-info' "$log"
      if grep -Eq '^main ssh-|^(daemon-reload|reload|restart|ufw (allow|--force|delete))' "$log"; then exit 1; fi
      if [[ $mode == old ]]; then grep -qx 'main --bootstrap-fail2ban 22' "$log"
      elif grep -q '^main --bootstrap' "$log"; then exit 1; fi
      grep -q 'MAIN.*SSH.*UFW' "$DATA_DIR/output"
      cmp "$cfg" "$DATA_DIR/original"
      [[ $(<"$state") == 22 ]]
    fi
  done
done
echo 'PASS: signed MAIN version gate (stub)'
for bind in 192.0.2.10 '[2001:db8::10]'; do
  fixture "bind-$bind"
  expected_host=${bind#\[}; expected_host=${expected_host%\]}
  run_block > "$DATA_DIR/output"
  grep -qx "probe $(<"$state")" "$log"
  if [[ $bind == *:* ]]; then grep -qx "cli ssh-activate $(<"$state") 2001:db8::1 $arm_id" "$log"; fi
done
expected_host=127.0.0.1
for caseid in active-jail-isp jail-late-error active-jail-late-change jail-single active-jail active-jail-owner jail jail-empty jail-empty-dropin jail-owner jail-link jail-noop jail-error; do
  fixture "$caseid"
  echo 24123 > "$state"
  expected_ports=24123,22
  expected_call="ssh-bootstrap 24123 192.0.2.1 $arm_id"
  if [[ $caseid == jail-single ]]; then
    echo 'Port 24123' > "$cfg"
    expected_ports=24123
    expected_call='--bootstrap-fail2ban 24123'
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
printf 'bootstrap %s\n' "$*" >> "${0%/*}/events"
ports=$2
if [[ $1 == ssh-bootstrap ]]; then ports+=,22; fi
dir=${0%/*}/f2b
[[ $dir != */jail-error/f2b ]] || exit 1
[[ $dir != */jail-noop/f2b ]] || exit 0
[[ ! -e $dir/jail.d/xkit-sshd.local && ! -L $dir/jail.d/xkit-sshd.local ]] || exit 0
mkdir -p "$dir/jail.d"
printf '[sshd]\nport = %s\n' "$ports" > "$dir/jail.d/xkit-sshd.local"
MOCK
  chmod +x "$DATA_DIR/xkit-panel"
  fail2ban-client() { echo "client $*" >> "$log"; [[ $scenario != jail-error ]]; }
  if [[ $caseid == jail-error ]]; then
    reject armed
    grep -q 'Fail2ban' "$DATA_DIR/output"
    if grep -Eq '^cli ssh-activate|^daemon-reload' "$log"; then exit 1; fi
  else
    run_block > "$DATA_DIR/output"
    if [[ $caseid == jail-single ]]; then check_access 24123 kept single
    else check_access 24123 moved fallback; fi
  fi
  actual=$(grep '^bootstrap ' "$log")
  if [[ $actual != "bootstrap $expected_call" ]]; then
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
echo 'PASS: Fail2ban arguments, refusal before reload, no duplicate bootstrap'
for caseid in custom multiple repeat restore repeat-no-ufw restore-no-ufw; do
  fixture "$caseid"
  case $caseid in
    custom) printf 'Port 2222\n' > "$cfg"; chosen=2222 ;;
    multiple) printf 'Port 2022\nPort 25001\n' > "$cfg"; echo 25001 > "$state"; chosen=25001 ;;
    *) chosen=22 ;;
  esac
  run_block > "$DATA_DIR/output"
  check_access "$chosen" kept single
  cmp "$cfg" "$DATA_DIR/original"
  [[ $(<"$state") == "$chosen" ]]
  if grep -Eq '^(reload|restart|cli ssh-|ufw (allow|delete|default|--force))' "$log"; then exit 1; fi
  if [[ $caseid == repeat* || $caseid == restore* ]] && grep -Eq '^(cli |apt )' "$log"; then exit 1; fi
done
for caseid in fresh socket active-isp active-extra active-wide active-profile active-wide-v6; do
  fixture "$caseid"
  ip=192.0.2.1
  if [[ $caseid == active-wide-v6 ]]; then ip=2001:db8::1; fi
  run_block > "$DATA_DIR/output"
  chosen=$(<"$state")
  check_access "$chosen" moved fallback
  grep -Fq "22 — только с IP $ip" "$DATA_DIR/output"
  [[ $chosen =~ ^[1-9][0-9]{4}$ && $chosen -le 65535 && $(stat -c %a "$state") == 600 ]]
  grep -qx "Port $chosen" "$cfg"
  grep -qx 'Port 22' "$cfg"
  tail -n +3 "$cfg" | cmp - "$DATA_DIR/original"
  if [[ $caseid == socket ]]; then grep -qx 'restart ssh.socket' "$log"; else grep -qx 'reload ssh.service' "$log"; fi
  grep -qx "cli ssh-preflight $chosen $ip" "$log"
  grep -qx "cli ssh-activate $chosen $ip $arm_id" "$log"
  awk -v p="$chosen" '
    /^cli ssh-arm / {arm=NR}
    /^cli ssh-bootstrap / && $3==p {jail=NR; n++}
    /^cli ssh-listen / && $3==p {listen=NR}
    /^apply config/ {apply=NR}
    /^(reload|restart) / {reload=NR}
    /^probe / && $2==22 {old=NR}
    /^probe / && $2==p {newport=NR}
    /^cli ssh-activate / {activate=NR}
    END {exit !(arm && n==1 && arm<jail && jail<listen && listen<apply && apply<reload && reload<old && reload<newport && old<activate && newport<activate)}' "$log"
  if grep -Eq '^ufw (allow|delete|default|--force)' "$log"; then exit 1; fi
  cp "$cfg" "$DATA_DIR/first"
  inode=$(stat -c %i "$state")
  : > "$log"; : > "$DATA_DIR/repeat"
  run_block > "$DATA_DIR/output" 2>&1
  check_access "$chosen" kept fallback
  cmp "$cfg" "$DATA_DIR/first"
  [[ $(<"$state") == "$chosen" && $(stat -c %i "$state") == "$inode" ]]
  if grep -Eq '^(reload|restart|cli|ufw (allow|delete|default|--force)) ' "$log"; then exit 1; fi
done
for bad in 443 8443 9999 10250 62789 65536; do
  fixture "saved-$bad"
  echo "$bad" > "$state"
  run_block > "$DATA_DIR/output"
  chosen=$(<"$state")
  ((chosen >= 10000 && chosen <= 65535 && chosen != 10250 && chosen != 62789))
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
