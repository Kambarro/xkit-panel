#!/bin/sh
# Run from the source root. No installed Xray, host DNS or live unit is used.
set -eu
export GOPROXY=off GOWORK=off GOFLAGS=-mod=readonly GOMAXPROCS=1
exec unshare -Urmpnf --mount-proc --propagation private sh -ec '
    mount -t tmpfs -o mode=0755 tmpfs /mnt
    export TMPDIR=/mnt
    ip link set lo up
    for ip in 1.1.1.1 8.8.8.8 9.9.9.9; do ip addr add "$ip/32" dev lo; done
    go build -o /mnt/xray github.com/xtls/xray-core/main
    go test -race -c -o /mnt/api.test ./internal/api
    XKIT_DNS_HTTP_TEST=/mnt/api.test XKIT_DNS_TEST_XRAY=/mnt/xray /usr/bin/python3 -I scripts/test_dns_xray.py -v
    go test -count=1 -run XrayDNS ./internal/api ./internal/nodesapi
'
