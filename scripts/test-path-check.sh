#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
lab=$(mktemp -d "${TMPDIR:-$PWD}/path-check.XXXXXXXX")
trap 'rm -rf -- "$lab"' EXIT
go test -c -o "$lab/path.test" ./internal/nodesapi
unshare -Urnmpf --mount-proc --propagation private bash -eu -c '
 ip link set lo up
 ip addr add 1.1.1.1/32 dev lo
 mount -t tmpfs tmpfs /run
 openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout /run/key -out /run/cert \
   -subj /CN=connectivitycheck.gstatic.com -addext subjectAltName=DNS:connectivitycheck.gstatic.com >/dev/null 2>&1
 openssl s_server -accept 1.1.1.1:443 -cert /run/cert -key /run/key -www -alpn h2 -quiet -groups X25519 -tls1_3 </dev/null >/dev/null 2>&1 &
 SSL_CERT_FILE=/run/cert XKIT_PATH_NETNS=yes "$1" -test.v -test.run "^TestPathCheck" -test.timeout=90s
' bash "$lab/path.test"
