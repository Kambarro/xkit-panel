#!/usr/bin/env bash
# Real Xray + nginx, disposable CA and loopback only. No Certbot or host services.
set -euo pipefail
[[ $$ == 1 && $(id -u) == 0 && $(findmnt -no PROPAGATION /) == private && $(ip -o link | wc -l) == 1 && $(ip -o link) == *lo:* ]] || exit 91
ip link set lo up
umask 022
exec 3<"${1:?Xray binary required}" 4<install.sh 5<"$(command -v awk)"
for d in /etc /var /tmp /run /home /root /usr/local;do mount -n -t tmpfs -o mode=755 tmpfs "$d";done
cd /run
export HOME=/tmp OPENSSL_CONF=/dev/null PATH=/run:/usr/sbin:/usr/bin:/sbin:/bin
install -m 755 /proc/self/fd/5 /run/awk
DOMAIN=web.example.invalid CAMO_DIR=/var/www/camo XRAY_DIR=/run
CERT_DIR=/etc/letsencrypt/live/$DOMAIN
mkdir -p "$CERT_DIR" "$CAMO_DIR" /etc/nginx/conf.d /var/log/nginx /var/cache/nginx /var/lib/nginx /var/www/xkit-acme/.well-known/acme-challenge
printf 'root:x:0:0::/:/bin/sh\n' >/etc/passwd
printf 'root:x:0:\n' >/etc/group
printf 'user root root; pid /run/nginx.pid; events {} http { access_log /run/requests; include /etc/nginx/conf.d/*.conf; } include /run/*.stream;\n' >/etc/nginx/nginx.conf
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=lab -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.crt 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=$DOMAIN -keyout "$CERT_DIR/privkey.pem" -out leaf.csr 2>/dev/null
printf 'subjectAltName=DNS:%s\n' "$DOMAIN" >ext
openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -extfile ext -out "$CERT_DIR/fullchain.pem" 2>/dev/null
export CURL_CA_BUNDLE=/run/ca.crt
printf 'web-probe' >"$CAMO_DIR/index.html"
printf 'acme-probe' >/var/www/xkit-acme/.well-known/acme-challenge/probe
install -m 755 /proc/self/fd/3 /run/xray
/run/xray version | awk 'NR==1'
SECRET=$(openssl rand -hex 8); SID=$(openssl rand -hex 4); PRIV=$(/run/xray x25519 | awk '/PrivateKey/{print $2}')
[[ -n $PRIV ]]
python3 -I - <<'PY'
import os,pathlib
src=os.fdopen(4).read()
for file,first,last in [('guard','# До любых изменений, включая установку пакетов и смену реквизитов.','# Fail2ban: preflight'),
                        ('templates','# === Xray config мастера ===','# === BBR'),
                        ('directory','acmeDirectory() {','acmeState() {'),
                        ('vhost','# === nginx маскировка ===','# === SSH HARDENING'),
                        ('publish','# После webroot','# TLS renewal: verified panel'),
                        ('effect','# HTTPS through REALITY: begin','if [[ "$CREDS_READY" != "1" ]]')]:
    body=src[src.index(first):src.index(last,src.index(first))]
    pathlib.Path(file).write_text(body)
PY
TMP=/tmp LE_WEBROOT=/var/www/xkit-acme DNS_AAAA=::1
export SSL_CERT_FILE=/run/ca.crt
conf=/etc/nginx/conf.d/xkit-panel.conf
source ./guard
source ./templates
source ./directory
source ./vhost
other=/etc/nginx/conf.d/other.conf
printf 'server { listen 80; server_name other.invalid; location / { return 200 "original"; } }\n' >"$other"
stop_fixture() {
  nginx -s stop || return 1
  for _ in {1..60}; do [[ -s /run/nginx.pid ]] || return 0; sleep .05; done
  return 1
}
systemctl() {
  echo "$*" >>calls
  case "$*" in
    daemon-reload) return 0;;
    'is-active --quiet nginx') [[ -s /run/nginx.pid ]] || return 3;;
    'show '*' nginx')
      if [[ -s /run/nginx.pid ]]; then
        local invocation
        invocation=$(<nginx.pid)
        if [[ $fault == changed-unit && ! -e $conf ]]; then invocation=1; fi
        printf 'ActiveState=active\nMainPID=%s\nInvocationID=%032x\nJob=\n' "$(<nginx.pid)" "$invocation"
      else
        printf 'ActiveState=inactive\nMainPID=0\nJob=\n'
      fi;;
    'start nginx')
      if [[ $fault == late ]]; then printf 'server { listen 8081; }\n' >"$other"; fi
      # A systemd service does not inherit the installer's directory lock.
      (exec {lock}<&-; nginx) || return 1
      panelWebProbe 8443 || return 1
      touch started
      if [[ $fault == interrupt ]]; then
        local caller=$BASHPID target
        target=$(mawk '/^PPid:/{print $2}' /proc/"$caller"/status)
        [[ $target != 1 && -n $target ]] || return 1
        kill -HUP "$target"
        touch sent-hup
      fi
      [[ $fault != start && $fault != changed-unit ]] || return 1
      if [[ $fault == late ]]; then ss -Hlnt 'sport = :8081' | grep -q '0.0.0.0:8081' && touch wildcard-live; fi
      if [[ $fault == probe ]]; then mv "$CAMO_DIR/index.html" saved-index; fi
      return 0;;
    'stop nginx') stop_fixture;;
    'reload nginx')
      if [[ -e $conf ]]; then
        case $fault in
          late-reload)
            printf 'server { listen 8081; }\n' >"$pending"
            nginx -s reload || return 1
            touch late-requested
            return 0;;
          ignored) return 0;;
          replaced) cp "$conf" replacement; mv -f replacement "$conf"; return 1;;
          edited) printf '# user edit\n' >>"$conf"; return 1;;
          extra)
            (exec {lock}<&-; exec python3 -I -c 'import socket,time; s=socket.create_server(("::",8081),family=socket.AF_INET6); time.sleep(60)') &
            echo $! >extra.pid
            for _ in {1..50}; do [[ -n $(ss -6Hlnt 'sport = :8081') ]] && break; sleep .05; done;;
          applied|stuck)
            nginx -s reload || return 1
            for _ in {1..40}; do
              if panelWebProbe 8443; then touch applied; break; fi
              sleep .05
            done
            return 1;;
        esac
      elif [[ $fault == stuck ]]; then
        return 0
      fi
      nginx -s reload;;
    *) echo "unexpected service command" >&2; return 1;;
  esac
}
curl() {
  if [[ $* == *"$SECRET"* ]]; then touch leaked; return 1; fi
  command curl "$@"
}
refuse() {
  : >calls
  if (source ./publish) >messages 2>&1; then echo "accepted $fault"; exit 1; fi
  if grep -Fq "$SECRET" messages || grep -Eq 'stop|restart' calls; then exit 1; fi
  [[ $(curl -q --noproxy '*' -fsS -H 'Host: other.invalid' http://127.0.0.1/) == original ]]
}
private='( sport = :8443 or sport = :8081 )'
inactive_refusal() {
  : >calls
  if (source ./publish) >messages 2>&1; then echo "accepted $fault"; exit 1; fi
  if grep -Fq "$SECRET" messages; then exit 1; fi
  [[ ! -s nginx.pid && ! -e $conf && -z $(ss -Hlnt "$private") ]] || { echo "left nginx running: $fault"; exit 1; }
  case $fault in
    start|probe|interrupt) [[ -f started && $(grep -c '^stop nginx' calls) == 1 ]]; rm started;;
    late) [[ ! -e started && $(grep -c '^start nginx' calls) == 1 ]] ;;
    *) if grep -Eq '^(stop|start|reload|restart) nginx' calls; then exit 1; fi;;
  esac
}
mv "$other" /run/saved-other
fault=start; inactive_refusal
fault=interrupt; inactive_refusal
[[ -f sent-hup ]]
echo 'PASS HUP during start restored inactive service'
fault=probe; inactive_refusal
mv saved-index "$CAMO_DIR/index.html"
fault=changed-unit
: >calls
if (source ./publish) >messages 2>&1; then exit 1; fi
[[ -s nginx.pid && -f started && ! -e $conf && $(grep -c '^stop nginx' calls || :) == 0 ]]
grep -q 'откат' messages
stop_fixture
rm started
cp saved-other "$other"
fault=foreign; inactive_refusal
cmp saved-other "$other"
printf 'server { listen 8443; }\n' >>"$other"
fault=wildcard; inactive_refusal
mv saved-other "$other"
nginx
master=$(<nginx.pid)
pending=/etc/nginx/conf.d/pending.conf
fault=late-reload
refuse
[[ -f late-requested && -f $pending && ! -e $conf && $(<nginx.pid) == "$master" ]]
[[ -z $(ss -Hlnt "$private") ]] || { echo 'FAIL late reload exposed listeners';exit 1; }
rm "$pending"
echo 'PASS late wildcard rejected without unloading the active site'
for addr in '8443' '*:08081' '[::]:8443' '8080-8082' '127.0.0.1:8081'; do
  fault=pending
  printf 'server { server_name hidden.invalid; "listen" # split\n "%s"; return 200 "%s"; }\n' "$addr" "$SECRET" >"$pending"
  nginx -t -q
  refuse
  if grep -Eq '^(start|reload) nginx' calls; then echo "activated $addr"; exit 1; fi
  [[ $(<nginx.pid) == "$master" && ! -e $conf && -z $(ss -Hlnt "$private") ]]
  rm "$pending"
done
fault=extra
refuse
[[ -n $(ss -6Hlnt 'sport = :8081') && ! -e $conf && $(<nginx.pid) == "$master" ]]
kill "$(<extra.pid)"
for _ in {1..50}; do [[ -z $(ss -Hlnt "$private") ]] && break; sleep .05; done
[[ -z $(ss -Hlnt "$private") ]]
fault=occupied
openssl s_server -accept 127.0.0.1:8443 -cert "$CERT_DIR/fullchain.pem" -key "$CERT_DIR/privkey.pem" -www -quiet >foreign.log 2>&1 & foreign=$!
for _ in {1..50}; do [[ -n $(ss -Hlnt 'sport = :8443') ]] && break; sleep .05; done
kill -0 "$foreign"
VERIFY_FAIL=0
source ./effect >messages 2>&1
[[ $VERIFY_FAIL == 1 && ! -e leaked ]] || { echo 'unsafe listener check'; exit 1; }
refuse
[[ ! -e $conf && $(grep -c '^reload nginx' calls || :) == 0 ]]
kill -0 "$foreign"
kill "$foreign"; wait "$foreign" || :
for fault in existing symlink conflict invalid ignored applied stuck replaced edited; do
  case $fault in
    existing) printf '# untouched\n' >"$conf";;
    symlink) ln -s /run/no-target "$conf";;
    conflict) printf 'server { listen 80; server_name %s; }\n' "$DOMAIN" > /etc/nginx/conf.d/conflict.conf;;
    invalid) printf 'bad directive;\n' >/etc/nginx/conf.d/invalid.conf;;
  esac
  refuse
  case $fault in
    existing) grep -Fxq '# untouched' "$conf"; rm "$conf";;
    symlink) [[ -L $conf && ! -e /run/no-target ]]; rm "$conf";;
    replaced) [[ -s $conf ]]; rm "$conf";;
    edited) grep -Fxq '# user edit' "$conf"; rm "$conf";;
    *) [[ ! -e $conf ]];;
  esac
  case $fault in
    conflict|invalid) ! grep -q reload.nginx calls || exit 1; rm "/etc/nginx/conf.d/$fault.conf";;
    ignored|applied) [[ $(grep -c '^reload nginx$' calls) == 2 ]];;
    stuck)
      grep -q 'откат' messages || { echo 'unverified rollback not reported'; exit 1; }
      panelWebProbe 8443
      nginx -s reload;;
  esac
  for _ in {1..60}; do [[ -z $(ss -Hlnt 'sport = :8443') ]] && break; sleep .05; done
  [[ -z $(ss -Hlnt 'sport = :8443') ]]
done
[[ -f applied ]]
fault=none
printf '# listen 8443;\nserver { listen 8090; return 200 "listen 8081; #"; }\n' >"$pending"
printf 'stream { server { listen 8443 udp; proxy_pass 127.0.0.1:18090; } }\n' >udp.stream
printf 'server { listen 8081 quic; ssl_protocols TLSv1.3; ssl_certificate %s/fullchain.pem; ssl_certificate_key %s/privkey.pem; }\n' "$CERT_DIR" "$CERT_DIR" >>"$pending"
nginx -t -q
source ./publish
for p in 8443 8081; do [[ -n $(ss -Hlnu "sport = :$p") ]]; done
[[ $(stat -c '%a:%h' "$conf") == 600:1 ]]
[[ $(curl -q --noproxy '*' -fsS -H "Host: $DOMAIN" 'http://[::1]/.well-known/acme-challenge/probe') == acme-probe ]] || { echo 'Missing IPv6 HTTP challenge'; exit 1; }
/run/xray run -c /run/config.json >/run/core.log 2>&1 & xp=$!
for _ in {1..70}; do ss -Hlnpt 'sport = :443'|grep -q xray && break;sleep .1;done
kill -0 "$xp"
[[ $(ss -Hlnt 'sport = :8081'|awk '{print $4}') == 127.0.0.1:8081 ]]
[[ $(ss -Hlnt 'sport = :8443'|awk '{print $4}') == 0.0.0.0:8443 ]] || { echo 'missing public TCP 8443'; exit 1; }
# Test a non-loopback address and actual UDP forwarding on the same number.
ip addr add 192.0.2.44/32 dev lo
curl -q --noproxy '*' -fsS --resolve "$DOMAIN:8443:192.0.2.44" --max-time 5 "https://$DOMAIN:8443/" |cmp - "$CAMO_DIR/index.html"
python3 -I - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as backend, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    backend.bind(('127.0.0.1', 18090))
    backend.settimeout(4)
    client.settimeout(4)
    client.connect(('192.0.2.44', 8443))
    client.send(b'probe')
    data, addr = backend.recvfrom(64)
    assert data == b'probe'
    backend.sendto(b'reply', addr)
    assert client.recv(64) == b'reply'
PY
echo 'PASS simultaneous HTTPS and UDP round trip on 192.0.2.44:8443'
for port in 443 8443; do
  curl -q --noproxy '*' -fsS --resolve "$DOMAIN:$port:127.0.0.1" --max-time 5 "https://$DOMAIN:$port/" |cmp - "$CAMO_DIR/index.html"
done
[[ $(curl -q --noproxy '*' -fsS -H "Host: $DOMAIN" http://127.0.0.1/.well-known/acme-challenge/probe) == acme-probe ]]
mkdir -p health/api
printf '{"panel":"ok","version":"test"}' >health/api/health
python3 -I -m http.server 8080 --directory /run/health --bind 127.0.0.1 >/run/health.log 2>&1 &
for _ in {1..50}; do [[ -n $(ss -Hlnt 'sport = :8080') ]] && break; sleep .05; done
VERIFY_FAIL=0
source ./effect
[[ $VERIFY_FAIL == 0 ]]
grep -q 'GET /api/health ' health.log
printf '{"panel":"down"}' >health/api/health
source ./effect
[[ $VERIFY_FAIL == 1 ]]
printf '{"panel":"ok"}' >health/api/health
VERIFY_FAIL=0
mv "$CERT_DIR/fullchain.pem" saved.pem
openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -set_serial 123 -extfile ext -out "$CERT_DIR/fullchain.pem" 2>/dev/null
source ./effect
[[ $VERIFY_FAIL == 1 ]]
mv saved.pem "$CERT_DIR/fullchain.pem"
VERIFY_FAIL=0
saved=$CAMO_DIR; CAMO_DIR=/run/missing; mkdir "$CAMO_DIR"; printf different >"$CAMO_DIR/index.html"
source ./effect
[[ $VERIFY_FAIL == 1 && ! -e leaked ]]
CAMO_DIR=$saved

# Exercise the installer's IP fallback (CN only) with another clean publication.
kill "$xp"; wait "$xp" || :
rm "$conf"
stop_fixture
rm "$other" "$pending" udp.stream
fault=late; inactive_refusal
[[ ! -e wildcard-live && -f $other ]]
rm "$other"
# Model the nginx.org dpkg conffile, not a local site renamed default.conf.
default=/etc/nginx/conf.d/default.conf
printf 'server { listen 80; server_name localhost; root /usr/share/nginx/html; }\n' >"$default"
mkdir -p /var/lib/dpkg
printf 'Package: nginx\nStatus: install ok installed\nVersion: 1.0\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: fixture\nConffiles:\n %s %s\n\n' "$default" "$(md5sum "$default" | awk '{print $1}')" >/var/lib/dpkg/status
printf 'server { server_name custom.invalid; }\n' >>"$default"
fault=custom; inactive_refusal
printf 'server { listen 80; server_name localhost; root /usr/share/nginx/html; }\n' >"$default"
fault=none
for _ in {1..60}; do [[ -z $(ss -Hlnt 'sport = :8443') ]] && break; sleep .05; done
unset DNS_AAAA
DOMAIN=192.0.2.1 CERT_DIR=/etc/xkit-panel/tls
mkdir -p "$CERT_DIR"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=$DOMAIN -keyout "$CERT_DIR/privkey.pem" -out "$CERT_DIR/fullchain.pem" 2>/dev/null
source ./templates
source ./publish
/run/xray run -c /run/config.json >/run/core.log 2>&1 & xp=$!
for _ in {1..70}; do ss -Hlnpt 'sport = :443'|grep -q xray && break;sleep .1;done
kill -0 "$xp"
VERIFY_FAIL=0
source ./effect
[[ $VERIFY_FAIL == 0 ]]
cp ca.crt "$CERT_DIR/fullchain.pem"
source ./effect
[[ $VERIFY_FAIL == 1 && ! -e leaked ]]
if grep -Fq "$SECRET" health.log requests; then exit 1; fi
echo 'PASS domain/IP TLS :443/:8443, IPv4/IPv6 HTTP challenge, health, private sockets, inactive/active conflicts, start/reload rollback and concurrent changes'
