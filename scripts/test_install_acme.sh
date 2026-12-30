#!/bin/bash
# bash scripts/test_install_acme.sh — из install.sh исполняется только секция TLS.
set -euo pipefail
cd "$(dirname "$0")/.."
exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin HOME=/tmp LANG=C GOMAXPROCS=1 GOFLAGS=-p=1 GOPROXY=off \
  unshare -Urmpnf --mount-proc --propagation private /bin/bash -eu -o pipefail <<'LAB'
for d in /etc /var /run /tmp; do mount -t tmpfs -o mode=0755 none "$d"; done
umask 022
ip link set lo up
mkdir -p /run/bin /var/cache/nginx /var/log/nginx /etc/nginx/conf.d /etc/ssl /tmp/work
printf 'nginx:x:0:0::/:/bin/false\n' >/etc/passwd
printf 'nginx:x:0:\n' >/etc/group
printf '[req]\ndistinguished_name = dn\n[dn]\n' >/etc/ssl/openssl.cnf
export OPENSSL_CONF=/etc/ssl/openssl.cnf SSL_CERT_FILE=/tmp/ca.crt TMP=/tmp/work DOMAIN=panel.example.org
mawk '/^# === TLS сертификат ===/{p=1} /^# === camo сайт /{exit} p' install.sh >/run/tls
cd /tmp
ln -s /usr/bin/mawk /run/bin/awk
for cmd in bash cat chmod cmp cp cut dirname flock grep ip ln mkdir mktemp mv openssl python3 readlink rm rmdir sed seq sha256sum sleep sort ss stat tail tr; do
  ln -s "$(command -v "$cmd")" /run/bin/"$cmd"
done
for cmd in systemctl certbot pkill curl nginx; do
  printf '#!/bin/bash\necho "%s $*" >>/run/calls; exit 1\n' "$cmd" >/run/bin/"$cmd"
done
chmod 755 /run/bin/{systemctl,certbot,pkill,curl,nginx}
export PATH=/run/bin
set -E
scenario=setup
trap 'echo "FAIL: $scenario:$LINENO"; cat /run/result /run/calls 2>/dev/null || true; tail -n 9 /run/access /var/log/nginx/error.log 2>/dev/null || true' ERR
key=(-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes)
openssl req -x509 "${key[@]}" -keyout ca.key -out ca.crt -subj /CN=TestCA -days 90 -addext basicConstraints=critical,CA:TRUE 2>/dev/null
leaf() {
  openssl req -new "${key[@]}" -keyout "$1.key" -out req -subj /CN=Test 2>/dev/null
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$2" >ext
  openssl x509 -req -in req -CA ca.crt -CAkey ca.key -set_serial "$3" -days "$4" -extfile ext -out "$1.crt" 2>/run/issuer || { cat /run/issuer; return 1; }
}
leaf valid "$DOMAIN" 2 60
leaf soon "$DOMAIN" 3 2
leaf other other.example.org 4 60
leaf expired "$DOMAIN" 5 0
# У корня и промежуточного CA разные ключи: без intermediate проверка обязана падать.
openssl req -new "${key[@]}" -keyout int.key -out int.req -subj /CN=Issuer 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE\n' >ext
openssl x509 -req -in int.req -CA ca.crt -CAkey ca.key -set_serial 6 -days 80 -extfile ext -out int.crt 2>/dev/null
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$DOMAIN" >ext
openssl x509 -req -in req -CA int.crt -CAkey int.key -set_serial 7 -days 60 -extfile ext -out partial.crt 2>/dev/null
cat partial.crt int.crt >complete.crt
le=/etc/letsencrypt
live=$le/live/$DOMAIN
root=/var/www/xkit-acme
challenge=$root/.well-known/acme-challenge
run_tls() {
  scenario=$1
  : >/run/calls
  local rc=0
  XKIT_NEW_LINEAGE=9 bash -euo pipefail -c 'source /run/tls; echo "flag=$XKIT_NEW_LINEAGE dir=$CERT_DIR"' >/run/result 2>&1 || rc=$?
  if [[ $2 == fail ]]; then
    [[ $rc != 0 ]]
  else
    [[ $rc == 0 ]]
    grep -Fxq "flag=$2 dir=${3:-$live}" /run/result
  fi
  echo "PASS $scenario"
}
mkdir -p "$live" "$le/renewal"
renewal=$le/renewal/$DOMAIN.conf
printf '[renewalparams]\nauthenticator = standalone\n' >"$renewal"
for name in valid soon expired other mismatch untrusted partial complete; do
  cp valid.key "$live/privkey.pem"
  cp valid.crt "$live/fullchain.pem"
  case $name in
    partial|complete) cp "$name.crt" "$live/fullchain.pem"; cp expired.key "$live/privkey.pem";;
    soon|other|expired) cp "$name.crt" "$live/fullchain.pem"; cp "$name.key" "$live/privkey.pem";;
    mismatch) cp other.key "$live/privkey.pem";;
    untrusted) openssl req -x509 -key valid.key -out "$live/fullchain.pem" -subj "/CN=$DOMAIN" -addext "subjectAltName=DNS:$DOMAIN" -days 60;;
  esac
  before=$(sha256sum "$live"/* "$renewal")
  rm -rf "$root"
  case $name in
    valid|soon|complete) run_tls reuse-$name 0; [[ -d $challenge ]];;
    *) run_tls reject-$name fail;;
  esac
  [[ ! -s /run/calls && $before == "$(sha256sum "$live"/* "$renewal")" ]]
done
rm -rf "$le"
DOMAIN=192.0.2.1 run_tls ip 0 /etc/xkit-panel/tls
openssl x509 -in /etc/xkit-panel/tls/fullchain.pem -noout -subject | grep -q '192.0.2.1'

cat >/etc/nginx/nginx.conf <<'EOF'
worker_processes 1;
events {}
http {
    access_log /run/access;
    server { listen 80 default_server; server_name keep.example.org; return 200 foreign; }
    include /etc/nginx/conf.d/*.conf;
}
EOF
cat >/run/bin/curl <<'EOF'
#!/bin/bash
case "$*" in
  *ifconfig.me*) echo 192.0.2.1;;
  *dns-query*type=AAAA*) echo '{}';;
  *dns-query*type=A*) echo '{"data":"192.0.2.1"}';;
  *http://127.0.0.1/*|*'http://[::1]/'*) exec /usr/bin/curl "$@";;
  *) exit 99;;
esac
EOF
cat >/run/bin/nginx <<'EOF'
#!/bin/bash
echo "nginx $*" >>/run/calls
if [[ ${fault:-} == test-fail && $1 == -[tT] && -e /etc/nginx/conf.d/xkit-acme.conf ]]; then
  exec /usr/sbin/nginx -t -g 'not_a_directive;'
fi
exec /usr/sbin/nginx "$@"
EOF
cat >/run/bin/systemctl <<'EOF'
#!/bin/bash
set -eu
echo "systemctl $*" >>/run/calls
case "$1" in
  is-active) [[ ${fault:-} != inactive ]] || exit 3; [[ -f /run/nginx.pid ]] || exit 3;;
  reload) /usr/sbin/nginx -s reload
    if [[ ${fault:-} == rollback-fail && ! -e /etc/nginx/conf.d/xkit-acme.conf ]]; then exit 1; fi
    if [[ ${fault:-} == reload-fail && -e /etc/nginx/conf.d/xkit-acme.conf ]]; then sleep .2; exit 1; fi;;
  *) exit 99;;
esac
EOF
cat >/run/bin/certbot <<'EOF'
#!/bin/bash
set -euo pipefail
echo "certbot $*" >>/run/calls
root=/var/www/xkit-acme
[[ " $* " != *' --standalone '* && " $* " != *' --force-renewal '* && " $* " != *' --duplicate '* ]]
[[ $1 == certonly && " $* " == *' --webroot '* && " $* " == *" -w $root "* && " $* " == *" --cert-name $DOMAIN "* && " $* " == *" -d $DOMAIN "* ]]
[[ " $* " == *" --webroot-map {\"$DOMAIN\":\"$root\"} "* ]]
file=$root/.well-known/acme-challenge/test-token
printf test-value >"$file"
trap 'rm -f "$file"' EXIT
[[ $(curl -qfsS -H "Host: $DOMAIN" http://127.0.0.1/.well-known/acme-challenge/test-token) == test-value ]]
case ${fault:-} in
  cert-fail) exit 1;;
  pending-cleanup) printf 'server { listen *:8081; }\n' >/etc/nginx/conf.d/pending.conf; exit 1;;
  missing) exit 0;;
  replaced) rm /etc/nginx/conf.d/xkit-acme.conf; printf '# keep' >/etc/nginx/conf.d/xkit-acme.conf;;
esac
le=/etc/letsencrypt
live=$le/live/$DOMAIN
archive=$le/archive/$DOMAIN
renewal=$le/renewal/$DOMAIN.conf
mkdir -p "$live" "$archive" "$le/renewal"
cp valid.key "$archive/privkey1.pem"
cp valid.crt "$archive/cert1.pem"
cp ca.crt "$archive/chain1.pem"
case ${fault:-} in
  key) cp other.key "$archive/privkey1.pem";;
  domain) cp other.key "$archive/privkey1.pem"; cp other.crt "$archive/cert1.pem";;
  chain) openssl req -x509 -key valid.key -out "$archive/cert1.pem" -subj "/CN=$DOMAIN" -addext "subjectAltName=DNS:$DOMAIN" -days 60;;
esac
cat "$archive/cert1.pem" ca.crt >"$archive/fullchain1.pem"
echo "archive_dir = $archive" >"$renewal"
for k in privkey cert chain fullchain; do
  ln -s "../../archive/$DOMAIN/${k}1.pem" "$live/$k.pem"
  echo "$k = $live/$k.pem" >>"$renewal"
done
printf '[renewalparams]\nauthenticator = webroot\n[[webroot_map]]\n%s = %s\n' "$DOMAIN" "$root" >>"$renewal"
if [[ ${fault:-} == fake-config ]]; then rm "$live/chain.pem"; fi
EOF
/usr/sbin/nginx
master=$(cat /run/nginx.pid)
conf=/etc/nginx/conf.d/xkit-acme.conf
request() { curl -qfsS --max-time 1 -H "Host: $1" http://127.0.0.1/.well-known/acme-challenge/keep; }
restored() {
  [[ $(cat /run/nginx.pid) == "$master" && $(request keep.example.org) == foreign ]]
  if grep -Eq '^systemctl (stop|start|restart)|^pkill |--standalone' /run/calls; then return 1; fi
  local ok=0
  for _ in {1..50}; do
    if [[ $(request "$DOMAIN") == foreign ]]; then ok=$((ok+1)); else ok=0; fi
    if [[ $ok == 3 ]]; then return; fi
    sleep .05
  done
  return 1
}
mkdir -p "$challenge"
printf keep >"$challenge/keep"
run_tls fresh 1
[[ ! -e $conf && $(grep -c '^certbot ' /run/calls) == 1 && $(grep -c '^systemctl reload nginx' /run/calls) == 2 ]]
[[ $(/usr/bin/find "$root" -type f) == "$challenge/keep" ]]
grep -Eq 'GET /\.well-known/acme-challenge/xkit-[[:alnum:]]{16} HTTP/1.1" 200 65 ' /run/access
restored
run_tls retry 0
[[ ! -s /run/calls ]]

rm -rf "$le"
for scenario in archive-only dangling-renewal dangling-live unsafe-root unsafe-challenge; do
  case $scenario in
    archive-only) mkdir -p "$le/archive/$DOMAIN";;
    dangling-renewal) mkdir -p "$le/renewal"; ln -s /tmp/missing "$renewal";;
    dangling-live) mkdir -p "$le/live"; ln -s /tmp/missing "$live";;
    unsafe-root) mv "$root" /tmp/saved; ln -s /tmp/saved "$root";;
    unsafe-challenge) mv "$challenge" /tmp/saved; ln -s /tmp/saved "$challenge";;
  esac
  run_tls "$scenario" fail
  [[ ! -s /run/calls ]]
  case $scenario in
    unsafe-root) rm "$root"; mv /tmp/saved "$root";;
    unsafe-challenge) rm "$challenge"; mv /tmp/saved "$challenge";;
  esac
  rm -rf "$le"
done
fault=inactive run_tls unmanaged-port fail
[[ $(grep -c '^certbot ' /run/calls || :) == 0 ]]
restored
pending=/etc/nginx/conf.d/pending.conf
printf 'server { listen # split\n "*:8443"; return 200 "private-marker"; }\n' >"$pending"
/usr/sbin/nginx -t -q
run_tls pending-listener fail
[[ ! -e $conf && -z $(ss -Hlnt 'sport = :8443') && $(grep -Ec 'certbot |reload nginx' /run/calls || :) == 0 ]]
if grep -q private-marker /run/result; then exit 1; fi
rm "$pending"
restored
fault=pending-cleanup run_tls pending-cleanup fail
[[ ! -e $conf && -e $pending && -z $(ss -Hlnt 'sport = :8081') && $(grep -c 'reload nginx' /run/calls) == 1 ]]
rm "$pending"
/usr/sbin/nginx -s reload
restored
for scenario in vhost vhost-link server-name test-fail reload-fail rollback-fail cert-fail missing key domain chain fake-config replaced; do
  export fault=$scenario
  case $scenario in
    vhost) printf '# keep' >"$conf";;
    vhost-link) ln -s /tmp/missing "$conf";;
    server-name) printf 'server { listen 80; server_name %s; return 200 fake; }\n' "$DOMAIN" >/etc/nginx/conf.d/conflict.conf;;
  esac
  run_tls "$scenario" fail
  case $scenario in
    vhost|vhost-link|server-name|test-fail|reload-fail) [[ $(grep -c '^certbot ' /run/calls || :) == 0 ]];;
    *) [[ $(grep -c '^certbot ' /run/calls) == 1 ]];;
  esac
  case $scenario in
    vhost|replaced) [[ $(cat "$conf") == '# keep' ]]; rm "$conf";;
    vhost-link) [[ $(readlink "$conf") == /tmp/missing ]]; rm "$conf";;
    server-name) rm /etc/nginx/conf.d/conflict.conf;;
    *) [[ ! -e $conf && ! -L $conf ]];;
  esac
  if [[ $scenario == replaced ]]; then /usr/sbin/nginx -s reload; fi
  restored
  rm -rf "$le"
done
unset fault
# Уже настроенный webroot: никаких reload, в том числе при ложном HTTP 200.
set_site() {
  printf 'server { listen 80; server_name %s; location /.well-known/acme-challenge/ { %s } }\n' "$DOMAIN" "$1" >"$conf"
  /usr/sbin/nginx -s reload
  for _ in {1..50}; do [[ $(request "$DOMAIN") == "$2" ]] && return; sleep .05; done
  return 1
}
set_site 'return 200 fake;' fake
run_tls fake-200 fail
[[ $(grep -Ec 'certbot |reload nginx' /run/calls || :) == 0 ]]
set_site "root $root;" keep
run_tls existing-route 1
[[ $(grep -c 'reload nginx' /run/calls || :) == 0 && $(request "$DOMAIN") == keep ]]
rm -rf "$le"
rm "$conf"
/usr/sbin/nginx -s quit
for _ in {1..50}; do [[ -e /run/nginx.pid ]] || break; sleep .05; done
[[ ! -e /run/nginx.pid ]]
run_tls inactive 1
[[ ! -e /run/nginx.pid && -z $(ss -H -ltn 'sport = :80') ]]
rm -rf "$le"
mkdir -p "$le/live/other.example.org"
cp valid.crt "$le/live/other.example.org/fullchain.pem"
run_tls same-san-other-lineage fail
[[ ! -s /run/calls ]]
LAB
