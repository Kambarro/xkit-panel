#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
lab=$(mktemp -d "${TMPDIR:-$PWD}/site-test.XXXXXXXX")
trap 'rm -f -- "$lab/site.test"; rmdir -- "$lab"' EXIT
GOTOOLCHAIN=local GOPROXY=off go test -mod=readonly -c -o "$lab/site.test" ./internal/tunnel

# Keep the test binary open across the tmpfs mounts, even if TMPDIR is /tmp.
unshare -Urnmpf --mount-proc --propagation private env -i PATH=/usr/local/bin:/usr/sbin:/usr/bin:/bin bash -eu <<'LAB' 3<"$lab/site.test"
umask 077
ip link set lo up
for dir in /run /var /etc /tmp /usr/local/etc; do
    mount -t tmpfs tmpfs "$dir"
done
cd /run
export HOME=/run TMPDIR=/run OPENSSL_CONF=/dev/null
version=$(xray version)
[[ $version == 'Xray 26.12.22 '* ]] || { printf 'Expected Xray 26.12.22, got %s\n' "$version" >&2; exit 1; }

cert=(openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1)
"${cert[@]}" -keyout ca.key -out ca.pem -subj /CN=site-lab -addext basicConstraints=critical,CA:TRUE
"${cert[@]}" -keyout site.key -out site.pem -subj /CN=site.example.org -addext subjectAltName=DNS:site.example.org -CA ca.pem -CAkey ca.key

mkdir -p /var/cache/nginx /var/lib/nginx /var/log/nginx /etc/nginx
printf 'root:x:0:0::/run:/bin/false\n' >/etc/passwd
printf 'root:x:0:\n' >/etc/group
mkdir www
printf '<html>local nginx site</html>' >www/index.html
cat >nginx.conf <<'NGINX'
user root root;
master_process off;
events {}
http {
    access_log off;
    server {
        listen 127.0.0.1:8443 ssl;
        server_name site.example.org;
        if ($host != site.example.org) { return 404; }
        ssl_certificate /run/site.pem;
        ssl_certificate_key /run/site.key;
        root /run/www;
    }
}
NGINX
nginx -e stderr -p /run -c /run/nginx.conf
export XKIT_SITE_NETNS=yes
exec /proc/self/fd/3 -test.run '^TestRealitySiteLive$' -test.v -test.timeout=60s
LAB
