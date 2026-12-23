#!/bin/bash
set -eu
# Linux only. Network, mounts, PIDs and firewall are isolated, SSH is local.
cd "$(dirname "$0")/.."
export SURVEY_LAB=$(mktemp -d "${TMPDIR:-$PWD}/xkit-survey.XXXXXXXX")
source scripts/build-probe.sh
prepare_probe
trap 'clean_probe; rm -f -- "$SURVEY_LAB/probe.test"; rmdir -- "$SURVEY_LAB"' EXIT
go test -tags xkit_probe -c -o "$SURVEY_LAB/probe.test" ./internal/nodesapi
unshare -Urmpnf --mount-proc --propagation private bash -ec '
ip link set lo up
ip addr add 1.1.1.1/32 dev lo
ip addr add 192.0.2.1/32 dev lo
ip addr add 192.0.2.2/32 dev lo
ip route del local 192.0.2.2 dev lo table local
ip route add local 192.0.2.2 dev lo src 192.0.2.1 table local
ip -6 addr add 2001:db8:20::1/128 dev lo nodad
ip -6 addr add 2001:db8:20::2/128 dev lo nodad
ip -6 route del local 2001:db8:20::2 dev lo table local
ip -6 route add local 2001:db8:20::2 dev lo src 2001:db8:20::1 table local
ip -6 route get 2001:db8:20::2
# Only a temporary INPUT exception can deliver traffic to the node.
ip6tables -A INPUT -d 2001:db8:20::2 -j DROP
mount -t tmpfs tmpfs /usr/local/etc
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /var/tmp
# The host ssh_config files are owned by an unmapped UID in this user namespace.
mount -t tmpfs tmpfs /etc/ssh
mount -t tmpfs tmpfs /var/lib
mkdir -m 700 /var/lib/xkit-panel
openssl req -x509 -newkey rsa:3072 -nodes -keyout /run/k -out /run/c -days 1 -subj /CN=cloudflare-dns.com >/dev/null 2>&1
openssl s_server -accept 1.1.1.1:443 -cert /run/c -key /run/k -www -alpn h2 -quiet -groups X25519 -tls1_3 </dev/null >/run/tls.log 2>&1 &
TMPDIR=/var/tmp XKIT_SURVEY_NETNS=yes "$SURVEY_LAB/probe.test" -test.v -test.run "^TestIsolated(TransportTraffic|AddressAPI|DownSurvey|SurveyAbort|SpareAWG|PinnedSSH)$" -test.timeout=300s
'