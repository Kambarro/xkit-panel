#!/bin/bash
# Run from the repository root. No network, host service, key or ACME access.
set -euo pipefail
export GOPROXY=off GOWORK=off GOMAXPROCS=2
for port in 0 1 2; do
  XKIT_SWITCH_PORT=$port unshare -Urmpnf --mount-proc --propagation private bash --noprofile --norc -eu <<'LAB'
test "$$" = 1 && test "$(id -u)" = 0 || exit 1
umask 0022
ip link set lo up
test -z "$(ip route show default)"
for d in /run /var /tmp /etc; do mount -t tmpfs -o mode=0755 tmpfs "$d"; done
mkdir -p /run/bin /var/tmp /var/log/nginx /var/lib/nginx /var/www /etc/ssl/certs
for x in ssh scp systemctl ufw certbot; do ln -s /bin/false /run/bin/$x; done
export PATH="/run/bin:$HOME/.local/bin:/usr/local/bin:/usr/sbin:/usr/bin:/bin:/sbin" TMPDIR=/tmp LANG=C.UTF-8
printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n' >/etc/passwd
printf 'root:x:0:\nnogroup:x:65534:\n' >/etc/group
printf '127.0.0.1 localhost\n192.0.2.2 example.com\n' >/etc/hosts
ip addr add 192.0.2.2/32 dev lo
ip addr add 1.1.1.1/32 dev lo
export XKIT_SWITCH_NS=1 SSL_CERT_FILE=/etc/letsencrypt/live/example.com/fullchain.pem
mkdir -p /run/node/etc/xray /run/node/bin /etc/nginx/conf.d /etc/letsencrypt/live/example.com /var/www/camo /etc/ufw
cp /usr/local/bin/xray /run/node/bin/
touch /etc/ufw/user.rules /etc/ufw/user6.rules
printf '80/tcp ALLOW IN Anywhere\n443/tcp ALLOW IN Anywhere\n192.0.2.2 443/udp ALLOW IN 192.0.2.1\n192.0.2.2 22002/tcp ALLOW IN 192.0.2.1\n' >/etc/ufw/user.rules
printf 'user root root; worker_processes 1; pid /run/nginx.pid; events {} http { access_log off; include /etc/nginx/conf.d/*.conf; }\n' >/etc/nginx/nginx.conf
printf 'test node site' >/var/www/camo/index.html

mkdir -p /var/cache/nginx

ln -s "$SSL_CERT_FILE" /etc/ssl/certs/ca-certificates.crt
go test -count=1 -race -v -timeout=120s -run '^TestSwitchTransportNamespace$' ./internal/nodesapi
LAB
done