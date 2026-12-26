#!/usr/bin/env bash
# Real Xray + disposable control sites. Never use host network or config.
set -euo pipefail
cd "$(dirname "$0")/.."
core=$(realpath "${XKIT_XRAY_BIN:-/usr/local/bin/xray}")
unshare -Urmpnf --mount-proc --propagation private bash -ec '
 [[ $$ == 1 && $(id -u) == 0 ]] || exit 91
 ip link set lo up
 test -z "$(ip route show default)"
 mount -t tmpfs tmpfs /run
 mount -t tmpfs tmpfs /usr/local/etc
 mkdir /usr/local/etc/xray
 touch /usr/local/etc/xray/.cascade-lab
 if ! [[ $1 -ef /usr/local/bin/xray ]]; then mount --bind "$1" /usr/local/bin/xray; fi
 nft add table ip cascade_lab
 nft "add chain ip cascade_lab output { type filter hook output priority 0; policy accept; }"
 openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout /run/key -out /run/cert \
  -subj /CN=node.invalid -addext subjectAltName=DNS:connectivitycheck.gstatic.com,DNS:cp.cloudflare.com,DNS:detectportal.firefox.com,DNS:node.invalid >/dev/null 2>&1
 go test -c -o /run/cascade.test ./internal/api
 TMPDIR=/run SSL_CERT_FILE=/run/cert XKIT_CASCADE_NETNS=yes /run/cascade.test -test.run "^Test(Cascade(Failover|Recovery)Live|AWGPathLive)$" -test.v -test.timeout=160s
 true
' bash "$core"
