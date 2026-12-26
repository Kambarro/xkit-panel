#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
version=@VERSION@
bin=@BINARY@
config=@CONFIG@
lock=@LOCK@
service=@SERVICE@
fleet=@FLEET@
guard=@FLEET_GUARD@
# Reserve stdout for the fleet result, including when a helper is noisy.
if (( fleet )); then exec 6>&1 >/dev/null; fi
for tool in python3 curl flock mktemp systemctl uname; do
  command -v "$tool" >/dev/null || { echo "required tool missing: $tool" >&2; exit 1; }
done
[[ -f "$bin" && -x "$bin" && -f "$config" ]] || { echo 'working binary/config required for safe update' >&2; exit 1; }
exec 9>"$lock"
flock -n 9 || { echo 'another update/restore job holds the lock' >&2; exit 75; }
if [[ -n "$guard" ]]; then
  exec 5>>"$guard"
  flock -sn 5 || { echo 'restore in progress' >&2; exit 75; }
fi
work=$(mktemp -d "$(dirname "$bin")/.xkit-xray-update-XXXXXX")
chmod 700 "$work"
mutating=0
was_active=0
previous_version=
stage=
original=
prepared=
replacing_bin=0

# Remote nodes cannot import Go util.WriteFileAtomic: this is the one streaming
# atomic-copy implementation for the shared master/node shell transaction.
atomic_copy() {
  python3 -I - "$1" "$2" <<'PY'
import os,shutil,sys,tempfile
src,dst=sys.argv[1:]
st=os.stat(src)
fd,tmp=tempfile.mkstemp(prefix='.xkit-copy-',dir=os.path.dirname(dst))
try:
    with os.fdopen(fd,'wb') as out,open(src,'rb') as inp:
        shutil.copyfileobj(inp,out)
        os.fchmod(out.fileno(),st.st_mode&0o777)
        os.fchown(out.fileno(),st.st_uid,st.st_gid)
        out.flush();os.fsync(out.fileno())
    os.replace(tmp,dst)
    d=os.open(os.path.dirname(dst),os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(d)
    finally:os.close(d)
finally:
    if os.path.exists(tmp):os.unlink(tmp)
PY
}
# Keep the exchange slot on the config filesystem, separate from the durable
# backup. A digest alone cannot distinguish another writer's identical file.
config_step() {
  python3 -I - "$1" "$config" "$stage/config.json" "$work/config.json" "$original" "$prepared" <<'PY'
import ctypes, hashlib, os, stat, sys
op, live, slot, backup, old, new = sys.argv[1:]

def check(ok):
    if not ok:
        raise SystemExit('Xray config changed during update')

def snapshot(path):
    with open(path, 'rb', opener=lambda p, f: os.open(p, f | os.O_NOFOLLOW | os.O_NONBLOCK)) as f:
        st = os.fstat(f.fileno())
        check(stat.S_ISREG(st.st_mode))
        h = hashlib.sha256()
        for block in iter(lambda: f.read(1024*1024), b''):
            h.update(block)
        digest = h.hexdigest()
        now = os.lstat(path)
        check(os.path.samestat(st, now) and st.st_ctime_ns == now.st_ctime_ns)
        return f'{st.st_dev}:{st.st_ino}:{st.st_mtime_ns}:{st.st_mode}:{st.st_uid}:{st.st_gid}:{digest}'

def exchange():
    if ctypes.CDLL(None).renameat2(-100, os.fsencode(slot), -100, os.fsencode(live), 2):
        raise SystemExit('cannot exchange Xray config')

if op == 'snapshot':
    print(snapshot(live))
elif op == 'prepare':
    check(snapshot(live) == old and snapshot(backup).split(':')[-1] == old.split(':')[-1])
    if snapshot(slot).split(':')[-1] != old.split(':')[-1]:
        if not hasattr(ctypes.CDLL(None), 'renameat2'):
            raise SystemExit('atomic Xray config exchange unavailable')
        st = os.stat(backup)
        with open(slot, 'rb') as f:
            os.fchown(f.fileno(), st.st_uid, st.st_gid)
            os.fchmod(f.fileno(), stat.S_IMODE(st.st_mode))
            os.fsync(f.fileno())
        print(snapshot(slot))
elif op == 'check':
    check(snapshot(live) == old and (not new or snapshot(slot) == new))
elif op == 'current':
    check(snapshot(live) == (new or old) and (not new or snapshot(slot) == old))
elif op in ('apply', 'rollback'):
    before, after = (old, new) if op == 'apply' else (new, old)
    if op == 'rollback' and snapshot(live) == old:
        sys.exit(0)
    check(snapshot(slot) == after and snapshot(live) == before)
    exchange()
    # A writer can win between the last check and renameat2. Return its file
    # rather than discarding it, but only while our inode is still installed.
    try:
        check(snapshot(slot) == before)
    except (OSError, SystemExit):
        if snapshot(live) == after:
            exchange()
        raise
    check(snapshot(live) == after)
    for path in (live, slot):
        fd = os.open(os.path.dirname(path), os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
PY
}
# Pin the live executable before comparing inodes: a recycled PID must not
# turn a root version probe into execution of an unrelated program.
live_xray() {
  local pid exe actual
  pid=$(systemctl show -p MainPID --value -- "$service") || return 1
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  exe=/proc/$pid/exe
  exec 7<"$exe" || return 1
  [[ /proc/self/fd/7 -ef "$bin" ]] || return 1
  actual=$(timeout -k 1 5 /proc/self/fd/7 version 2>/dev/null | awk 'NR==1 && $1=="Xray" {print $2}') || return 1
  [[ "$actual" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$exe" -ef /proc/self/fd/7 && "$exe" -ef "$bin" ]] || return 1
  printf '%s %s\n' "$pid" "$actual"
}
still_running() {
  local now
  systemctl is-active --quiet -- "$service" >/dev/null 2>&1 || return 1
  now=$(live_xray) && [[ "$now" == "$1" ]]
}
ready() {
  local i started
  for i in {1..30}; do
    if systemctl is-active --quiet -- "$service" >/dev/null 2>&1; then
      (( fleet )) || return 0
      # Type=simple can be active before exec. After the first verified PID,
      # however, a restart is a real failure, not another candidate to accept.
      if ! started=$(live_xray); then sleep 0.2; continue; fi
      [[ "$started" == *" $1" ]] || return 1
      sleep 1 || return 1
      still_running "$started"
      return
    fi
    sleep 0.2
  done
  return 1
}
finish() {
  rc=$?
  trap - EXIT INT TERM
  # A disconnected output pipe or a closed stderr must not abort recovery.
  # Recovery commands below check their own status; keep the original failure.
  set +e
  trap '' PIPE
  recovery=0
  if (( rc != 0 && mutating )); then
    echo "Xray update failed (exit $rc); restoring previous binary; backup: $work" >&2
    if ! systemctl stop -- "$service"; then echo 'rollback: cannot quiesce replacement service' >&2; recovery=1; fi
    # The migrated config passed both cores; the original may break the new one.
    if (( replacing_bin )) && ! atomic_copy "$work/previous" "$bin"; then
      echo 'rollback: previous binary restoration failed; leaving config in place' >&2
      recovery=1
    elif [[ -n "$prepared" ]] && ! config_step rollback; then
      echo "rollback: Xray config changed or restoration failed; inspect $stage" >&2
      recovery=1
    elif [[ -n "$original" && -z "$prepared" ]] && ! config_step check; then
      echo 'rollback: previous Xray config no longer current' >&2
      recovery=1
    fi
    if (( was_active && recovery == 0 )); then
      if ! systemctl start -- "$service"; then echo 'rollback: previous service start failed' >&2; recovery=1;
      elif ! ready "$previous_version"; then echo 'rollback: previous service readiness failed' >&2; recovery=1; fi
    fi
    if [[ -n "$original" ]] && (( ! recovery )) && ! config_step check; then
      echo 'rollback: previous Xray config no longer current' >&2
      recovery=1
    fi
    if (( recovery )); then rc=73; else echo 'rollback: previous binary/service state restored' >&2; fi
  fi
  if [[ -n "$stage" ]] && (( ! recovery )); then
    rm -f -- "$stage/config.json"
    rmdir -- "$stage"
  fi
  # Keep the working binary+config snapshot for manual recovery. Only remove
  # transaction-owned downloads; never remove an existing backup or user file.
  rm -f -- "$work/archive.zip" "$work/archive.zip.dgst" "$work/candidate"
  if (( fleet && ! mutating )) && [[ ! -e "$work/previous" ]]; then
    rm -f -- "$work/probe.log"
    rmdir -- "$work"
  fi
  if (( fleet && rc != 0 && mutating && ! recovery )); then echo XKIT_FLEET_ROLLED_BACK >&2; fi
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if state=$(systemctl is-active -- "$service" 2>"$work/probe.log"); then
  [[ "$state" == active ]] || { echo 'unknown initial service state' >&2; exit 1; }
  was_active=1
else
  case "$state" in inactive|failed) ;; *) echo 'cannot determine initial service state' >&2; exit 1;; esac
fi
if (( fleet )); then
  (( was_active )) || { echo 'fleet update requires an active Xray service' >&2; exit 1; }
  initial=$(live_xray) || { echo 'cannot verify running Xray binary/version' >&2; exit 1; }
  read -r _ previous_version <<<"$initial"
  if [[ "$previous_version" == "$version" ]]; then
    sleep 1
    still_running "$initial" || { echo 'running Xray changed during check' >&2; exit 1; }
    printf 'current %s\n' "$version" >&6
    exit 0
  fi
fi
machine=$(uname -m)
case "$machine" in x86_64) arch=64; elf_machine=62;; aarch64|arm64) arch=arm64-v8a; elf_machine=183;; *) echo 'unsupported Xray architecture' >&2; exit 1;; esac
# Avoid braced substitutions: systemd-run may expand them before bash.
asset="Xray-linux-$arch.zip"
url="https://github.com/XTLS/Xray-core/releases/download/v$version/$asset"
curl -fsSL --retry 3 --retry-all-errors --connect-timeout 15 --max-time 300 --max-filesize 157286400 -o "$work/archive.zip" "$url"
curl -fsSL --retry 3 --retry-all-errors --connect-timeout 15 --max-time 60 --max-filesize 65536 -o "$work/archive.zip.dgst" "$url.dgst"
# Upstream Xray-install checks the SHA256 line in the release .dgst. Require one
# unambiguous digest; extract only the bounded regular xray member, not the ZIP.
python3 - "$work" "$elf_machine" <<'PY'
import hashlib,os,re,stat,struct,sys,zipfile
work,expected_machine=sys.argv[1],int(sys.argv[2])
archive=os.path.join(work,'archive.zip')
with open(archive+'.dgst',encoding='ascii') as f:digests=re.findall(r'(?im)^SHA2?-?256(?:\s*\([^\r\n]*\))?\s*=\s*([0-9a-f]{64})\s*$',f.read())
if len(digests)!=1:raise SystemExit('missing/ambiguous SHA256 digest')
with open(archive,'rb') as f:
    digest=hashlib.sha256()
    for block in iter(lambda:f.read(1024*1024),b''):digest.update(block)
    actual=digest.hexdigest()
if actual.lower()!=digests[0].lower():raise SystemExit('Xray checksum mismatch')
with zipfile.ZipFile(archive) as z:
    members=[i for i in z.infolist() if i.filename=='xray']
    if len(members)!=1:raise SystemExit('missing/duplicate Xray member')
    i=members[0]
    if i.file_size<=0 or i.file_size>268435456 or stat.S_ISLNK(i.external_attr>>16):raise SystemExit('invalid Xray member')
    data=z.read(i)
if len(data)<64 or data[:4]!=b'\x7fELF' or data[4]!=2 or data[5]!=1 or struct.unpack('<H',data[18:20])[0]!=expected_machine:raise SystemExit('Xray ELF architecture mismatch')
p=os.path.join(work,'candidate')
with open(p,'xb') as f:f.write(data);os.fchmod(f.fileno(),0o755);f.flush();os.fsync(f.fileno())
PY
candidate_version=$("$work/candidate" version | awk 'NR==1 {print $2}')
[[ "$candidate_version" == "$version" ]] || { echo 'candidate version does not match selected release' >&2; exit 1; }
atomic_copy "$bin" "$work/previous"
migrate=$(python3 -I -c 'import sys; print(int(tuple(map(int, sys.argv[1].split("."))) >= (26,12,22)))' "$version")
if (( migrate || fleet )); then
  exec 8<"$(dirname "$config")"
  flock -n 8 || { echo 'another migration holds the Xray config lock' >&2; exit 75; }
  original=$(config_step snapshot)
fi
atomic_copy "$config" "$work/config.json"
test_config="$config"
if (( migrate )); then
  stage=$(mktemp -d "$(dirname "$config")/.xkit-xray-config-XXXXXX")
  if ! python3 -I - "$work/config.json" "$stage/config.json" >/dev/null 2>&1 <<'XKIT_FLATTEN_PY'
@FLATTEN@
XKIT_FLATTEN_PY
  then
    echo 'cannot migrate Xray config; check outbound settings' >&2
    exit 1
  fi
  prepared=$(config_step prepare)
  if [[ -n "$prepared" ]]; then
    test_config="$stage/config.json"
    "$bin" run -test -config "$test_config" >/dev/null 2>&1 || { echo 'previous Xray rejects migrated config' >&2; exit 1; }
  fi
fi
"$work/candidate" run -test -config "$test_config" >/dev/null 2>&1 || { echo 'candidate rejects current Xray config' >&2; exit 1; }
if (( fleet )); then
  still_running "$initial" || { echo 'running Xray changed before update' >&2; exit 1; }
fi
if [[ -n "$original" ]]; then config_step check; fi
mutating=1
if (( was_active )); then systemctl stop -- "$service"; fi
if [[ -n "$prepared" ]]; then config_step apply; fi
"$work/candidate" run -test -config "$config" >/dev/null 2>&1 || { echo 'candidate rejects latest Xray config' >&2; exit 1; }
if [[ -n "$original" ]]; then config_step current; fi
replacing_bin=1
atomic_copy "$work/candidate" "$bin"
if (( was_active )); then
  if [[ -n "$original" ]]; then config_step current; fi
  systemctl start -- "$service"
  ready "$version" || { echo 'updated Xray service not ready' >&2; exit 1; }
fi
if [[ -n "$original" ]]; then config_step current; fi
if (( fleet )); then printf 'updated %s\n' "$version" >&6; else printf '%s\n' "$version"; fi
