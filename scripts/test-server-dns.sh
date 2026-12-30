#!/usr/bin/env bash
# Bind only inside the private namespace; no route to real DNS servers.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off GOPROXY=off
unshare -Urmpnf --mount-proc --propagation private bash -ec '
  ip link set lo up
  test -z "$(ip route show default)"
  dir=$(mktemp -d --tmpdir dns-test.XXXXXXXX)
  mount -t tmpfs tmpfs "$dir"
  printf "nameserver 127.0.0.2\nnameserver 127.0.0.3\nnameserver ::1\noptions timeout:1 attempts:1\n" >"$dir/resolv.test"
  mount --bind "$dir/resolv.test" /etc/resolv.conf
  XKIT_DNS_NETNS=yes GODEBUG=netdns=go go test -count=1 -v -run "^TestServerDNSNamespace$" ./internal/api
'
