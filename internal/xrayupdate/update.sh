#!/usr/bin/env bash
set -Eeuo pipefail
version=@VERSION@
bin=@BINARY@
config=@CONFIG@
lock=@LOCK@
service=@SERVICE@
for tool in python3 curl flock mktemp systemctl uname; do
  command -v "$tool" >/dev/null || { echo "required tool missing: $tool" >&2; exit 1; }
done
[[ -f "$bin" && -x "$bin" && -f "$config" ]] || { echo 'working binary/config required for safe update' >&2; exit 1; }
exec 9>"$lock"
flock -n 9 || { echo 'another update/restore job holds the lock' >&2; exit 75; }
work=$(mktemp -d "$(dirname "$bin")/.xkit-xray-update-XXXXXX")
chmod 700 "$work"
mutating=0
was_active=0

# Remote nodes cannot import Go util.WriteFileAtomic: this is the one streaming
# atomic-copy implementation for the shared master/node shell transaction.
atomic_copy() {
  python3 - "$1" "$2" <<'PY'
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
ready() {
  for i in {1..30}; do
    if systemctl is-active --quiet -- "$service" >/dev/null 2>&1; then return 0; fi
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
  if (( rc != 0 && mutating )); then
    echo "Xray update failed (exit $rc); restoring previous binary; backup: $work" >&2
    recovery=0
    if ! systemctl stop -- "$service"; then echo 'rollback: cannot quiesce replacement service' >&2; recovery=1; fi
    if ! atomic_copy "$work/previous" "$bin"; then echo 'rollback: previous binary restoration failed' >&2; recovery=1; fi
    if (( was_active && recovery == 0 )); then
      if ! systemctl start -- "$service"; then echo 'rollback: previous service start failed' >&2; recovery=1;
      elif ! ready; then echo 'rollback: previous service readiness failed' >&2; recovery=1; fi
    fi
    if (( recovery )); then rc=73; else echo 'rollback: previous binary/service state restored' >&2; fi
  fi
  # Keep the working binary+config snapshot for manual recovery. Only remove
  # transaction-owned downloads; never remove an existing backup or user file.
  rm -f -- "$work/archive.zip" "$work/archive.zip.dgst" "$work/candidate"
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
machine=$(uname -m)
case "$machine" in x86_64) arch=64; elf_machine=62;; aarch64|arm64) arch=arm64-v8a; elf_machine=183;; *) echo 'unsupported Xray architecture' >&2; exit 1;; esac
asset="Xray-linux-${arch}.zip"
url="https://github.com/XTLS/Xray-core/releases/download/v${version}/${asset}"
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
"$work/candidate" run -test -config "$config" >"$work/config-test.log" 2>&1 || { echo 'candidate rejects current Xray config' >&2; exit 1; }
atomic_copy "$bin" "$work/previous"
atomic_copy "$config" "$work/config.json"
mutating=1
if (( was_active )); then systemctl stop -- "$service"; fi
# Re-test immediately before replacement: a concurrent controller may have
# legitimately updated config during the download. Never overwrite its config.
"$work/candidate" run -test -config "$config" >"$work/config-test.log" 2>&1 || { echo 'candidate rejects latest Xray config' >&2; exit 1; }
atomic_copy "$work/candidate" "$bin"
if (( was_active )); then
  systemctl start -- "$service"
  ready || { echo 'updated Xray service not ready' >&2; exit 1; }
fi
printf '%s\n' "$version"
