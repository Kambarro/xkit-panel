#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off GOPROXY=off GOFLAGS=-mod=readonly GOMAXPROCS=1
unshare -Urmpnf --mount-proc --propagation private bash -ec '
  ip link set lo up
  test -z "$(ip route show default)"
  mount -t tmpfs tmpfs /run
  mount -t tmpfs tmpfs /usr/local/etc
  mkdir /usr/local/etc/xray /run/xkit-dns-test
  export TMPDIR=/run/xkit-dns-test
  printf "nameserver 127.0.0.2\nnameserver 127.0.0.3\nnameserver ::1\noptions timeout:1 attempts:1\n" > /run/resolv.conf
  printf "hosts: files dns\n" > /run/nsswitch.conf
  printf "127.0.0.1 localhost\n" > /run/hosts
  for file in resolv.conf nsswitch.conf hosts; do mount --bind /run/$file /etc/$file; done
  # These addresses exist on lo only, with no route off this machine.
  ip addr add 8.8.8.8/32 dev lo
  ip addr add 1.1.1.1/32 dev lo
  ip -6 addr add 2606:4700:4700::1111/128 dev lo nodad
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=dns.google -addext "subjectAltName=DNS:dns.google,IP:2606:4700:4700::1111" \
    -keyout /run/node.key -out /run/node.crt
  export XKIT_NODE_DNS_NETNS=yes SSL_CERT_FILE=/run/node.crt
  go test -count=1 -v -run "^TestNodeDNS" "$@" ./internal/nodesapi
' bash "$@"
