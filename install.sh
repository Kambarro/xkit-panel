#!/usr/bin/env bash
# XKIT Panel — one-command install.
# curl -fsSL https://raw.githubusercontent.com/kambarro/xkit-panel/main/install.sh | bash
# Спрашивает ТОЛЬКО домен (или IP) — остальное дефолты. Маскировка по умолчанию.
# Ставит: xray + panel + nginx camo + TLS + systemd. Печатает URL+логин+пароль.
set -euo pipefail
# Аварийный trap: при set -e любой необработанный сбой раньше завершал скрипт
# МОЛЧА (реальный кейс: SIGPIPE 141 в `xray version | head -1`). Теперь видно
# строку и код.
trap 'rc=$?; echo; echo "ОШИБКА: установка прервана (код $rc), строка $LINENO."; echo "  Повторите запуск; если повторяется — пришлите этот вывод."' ERR

REPO="kambarro/xkit-panel"
BRANCH="main"
INSTALL_DIR="/usr/local/bin"
DATA_DIR="/var/lib/xkit-panel"
XRAY_DIR="/usr/local/etc/xray"
CAMO_DIR="/var/www/camo"

echo "╔══════════════════════════════════════╗"
echo "║        XKIT Panel — установка        ║"
echo "╚══════════════════════════════════════╝"

# root check
if [[ $EUID -ne 0 ]]; then echo "Запустите от root: sudo bash install.sh"; exit 1; fi

# === RESTORE MODE: install.sh --restore <archive> ===
RESTORE_ARCHIVE=""
if [[ "${1:-}" == "--restore" ]]; then
  RESTORE_ARCHIVE="${2:-}"
  if [[ -z "$RESTORE_ARCHIVE" ]]; then
    echo "Укажите архив: bash install.sh --restore /path/to/xkit-panel-backup-*.tar.gz"
    exit 1
  fi
  if [[ ! -f "$RESTORE_ARCHIVE" ]]; then
    echo "Архив не найден: $RESTORE_ARCHIVE"
    exit 1
  fi
  echo "╔══════════════════════════════════════╗"
  echo "║   XKIT Panel — установка + restore   ║"
  echo "╚══════════════════════════════════════╝"
  echo "Архив: $RESTORE_ARCHIVE"
fi

# Fail2ban: preflight
F2B_FRESH=0
if [[ -z "$RESTORE_ARCHIVE" && $# == 0 && ! -e "$DATA_DIR" && ! -L "$DATA_DIR" &&
      ! -e "$INSTALL_DIR/xkit-panel" && ! -L "$INSTALL_DIR/xkit-panel" &&
      ! -e /etc/systemd/system/xkit-panel.service && ! -L /etc/systemd/system/xkit-panel.service ]]; then
  F2B_FRESH=1
fi

# === МИНИМУМ вопросов: только домен/IP ===
# УРОК XKIT (input_clean): read -r без readline оставляет DEL/BS/escape-хвосты после
# правки ввода; кириллица/пробелы ломают regex. Чистим управляющие символы + trim
# ДО валидации. Валидация строгая, но чистятся только артефакты терминала.
clean_input() { printf '%s' "$1" | tr -d '[:cntrl:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'; }
DOMAIN="${XKIT_DOMAIN:-}"

if [[ -z "$DOMAIN" ]]; then
  # Пытаемся спросить интерактивно даже при pipe (curl | bash) — читаем из /dev/tty
  # Если /dev/tty доступен и это не CI — спрашиваем
  if [[ -t 1 && -r /dev/tty ]]; then
    read -rp "Домен мастера (например vpn.example.com) или Enter для IP: " DOMAIN < /dev/tty || true
  fi
  DOMAIN="$(clean_input "$DOMAIN")"
  if [[ -z "$DOMAIN" ]]; then
    DOMAIN=$(curl -s --max-time 8 ifconfig.me || curl -s --max-time 8 api.ipify.org || echo "")
    DOMAIN="$(clean_input "$DOMAIN")"
    [[ -n "$DOMAIN" ]] && echo "Используем IP: $DOMAIN"
  fi
fi
# валидация домена/IP ДО любых необратимых шагов (урок: пустой XKIT_HOST проходил
# через необратимые шаги и установка умирала позже). Пустой/невалидный = явный die.
if [[ -z "$DOMAIN" ]]; then
  echo "ОШИБКА: не указан домен/IP и не удалось определить внешний IP. Задайте XKIT_DOMAIN=<домен|IP>."
  exit 1
fi
if [[ ! "$DOMAIN" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && [[ ! "$DOMAIN" =~ ^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?\.[a-zA-Z]{2,}$ ]]; then
  printf 'ОШИБКА: невалидный домен/IP: %q\n' "$DOMAIN"
  echo "  Ожидается домен (vpn.example.com) или IPv4 (1.2.3.4). Проверьте ввод (кириллица/спецсимволы недопустимы)."
  exit 1
fi
echo "→ Мастер: $DOMAIN"

# === зависимости ===
# УРОК XKIT: unattended-upgrades держит dpkg-лок минутами → apt без Lock::Timeout
# мгновенно отказывает. Все apt-get с -o DPkg::Lock::Timeout=300.
echo "→ Установка зависимостей…"
export DEBIAN_FRONTEND=noninteractive
APT_OPTS="-o DPkg::Lock::Timeout=300"
apt-get $APT_OPTS update -qq || { echo "ОШИБКА: apt-get update не удался (проверьте сеть/репозитории)"; exit 1; }
apt-get $APT_OPTS install -y -qq curl unzip sqlite3 sshpass certbot python3-certbot-nginx gnupg >/dev/null 2>&1 || {
  echo "ОШИБКА: не удалось установить зависимости (curl unzip sqlite3 sshpass certbot gnupg)"; exit 1; }

# === nginx из nginx.org (НЕ Ubuntu nginx!) ===
# КРИТИЧНО (NGINX2Root, 18.11.2026): 5 CVE CVSS 9.2, RCE без auth через HTTP/2 + root через
# SCTP-баг ядра. Ubuntu nginx (1.24 на 24.04) НЕ получает фикс вовремя. Ставим nginx.org stable
# (>=1.30.7) / mainline (>=1.31.9). Ubuntu-пакет nginx НЕ используем.
UBUNTU_CODENAME=$(. /etc/os-release && echo "$VERSION_CODENAME")
curl -fsSL https://nginx.org/keys/nginx_signing.key | gpg --batch --yes --dearmor -o /usr/share/keyrings/nginx-archive-keyring.gpg 2>/dev/null
# Явно STABLE-ветка nginx.org (mainline — только осознанно, через UI/репо).
# apt pin: nginx.org приоритетнее Ubuntu-пакета (иначе apt может взять Ubuntu nginx).
echo "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] http://nginx.org/packages/ubuntu $UBUNTU_CODENAME nginx" > /etc/apt/sources.list.d/nginx.list
printf 'Package: nginx*\nPin: origin nginx.org\nPin-Priority: 900\n' > /etc/apt/preferences.d/nginx-pin
apt-get $APT_OPTS update -qq
apt-get $APT_OPTS install -y -qq nginx >/dev/null 2>&1 || { echo "ОШИБКА: nginx.org nginx не установился"; exit 1; }
NGINX_VER=$(nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
echo "→ nginx $NGINX_VER (nginx.org stable, NGINX2Root fixed)"

# === архитектура ===
ARCH=$(uname -m)
case "$ARCH" in
  x86_64) XRAY_ARCH="64";;
  aarch64) XRAY_ARCH="arm64-v8a";;
  *) echo "Неподдерживаемая архитектура: $ARCH"; exit 1;;
esac

# === Xray ===
# УРОК XKIT: GitHub-загрузки с РФ-хостов троттлятся/обрываются → --retry-all-errors
# + -C - (resume) + длинный --max-time, а не один короткий timeout.
echo "→ Установка Xray…"
mkdir -p "$XRAY_DIR" /usr/local/share/xray
# geoip/geosite для RU-direct routing (трафик .ru не покидает Россию)
if [[ ! -f /usr/local/share/xray/geoip.dat ]]; then
  curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 -C - --max-time 600 \
    -o /usr/local/share/xray/geoip.dat "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat" \
    || { echo "ОШИБКА: не удалось скачать geoip.dat с GitHub (сеть/троттлинг). Повторите позже."; exit 1; }
  curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 -C - --max-time 600 \
    -o /usr/local/share/xray/geosite.dat "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat" \
    || { echo "ОШИБКА: не удалось скачать geosite.dat с GitHub (сеть/троттлинг). Повторите позже."; exit 1; }
fi
TMP=$(mktemp -d)
# ИНВАРИАНТ: версия xray = xrayPinnedVersion в internal/api/system_update.go
# (= xray-core в go.mod панели). latest ЗАПРЕЩЁН: новое ядро меняет wire-format
# gRPC (routing geodata 26.11.x) и молча ломает ReplaceRules у собранной панели.
XRAY_PIN="26.11.9"
curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 -C - --max-time 600 \
  -o "$TMP/xray.zip" "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_PIN}/Xray-linux-${XRAY_ARCH}.zip" \
  || { echo "ОШИБКА: не удалось скачать Xray с GitHub (сеть/троттлинг). Повторите позже."; exit 1; }
unzip -o -q "$TMP/xray.zip" xray -d "$TMP" || { echo "ОШИБКА: архив Xray повреждён"; exit 1; }
install -m755 "$TMP/xray" "$INSTALL_DIR/xray"
XRAY_VER=$("$INSTALL_DIR/xray" version 2>/dev/null | awk 'NR==1{print $2}')
echo "  Xray $XRAY_VER"

# === REALITY ключи мастера ===
KEYS=$("$INSTALL_DIR/xray" x25519)
PRIV=$(printf '%s\n' "$KEYS" | awk '/PrivateKey/{print $2; exit}')
PUB=$(printf '%s\n' "$KEYS" | awk '/Password|PublicKey/{sub(/.*: /,""); print; exit}')
if [[ -z "$PRIV" || -z "$PUB" ]]; then
  echo "ОШИБКА: не удалось извлечь REALITY-ключи из 'xray x25519' (неожиданный формат вывода)."
  exit 1
fi
SID=$(openssl rand -hex 4)
TUNNEL_UUID=$(cat /proc/sys/kernel/random/uuid)

# === верификация релиза (SHA-256 + Ed25519 подпись, принцип «не доверяй — проверяй») ===
# Публичный ключ подписи — в репо assets/allowed_signers. Не совпало → отказ установки.
verify_artifact() {
  local file="$1" name="$2"
  local base="https://github.com/${REPO}/releases/latest/download"
  local raw="https://raw.githubusercontent.com/${REPO}/main/assets"
  # SHA256SUMS + подпись + allowed_signers (кешируем в TMP)
  [[ -f "$TMP/SHA256SUMS" ]] || curl -fsSL -o "$TMP/SHA256SUMS" "$base/SHA256SUMS" 2>/dev/null || return 1
  [[ -f "$TMP/SHA256SUMS.sig" ]] || curl -fsSL -o "$TMP/SHA256SUMS.sig" "$base/SHA256SUMS.sig" 2>/dev/null || return 1
  [[ -f "$TMP/allowed_signers" ]] || curl -fsSL -o "$TMP/allowed_signers" "$raw/allowed_signers" 2>/dev/null || return 1
  # подпись файла SHA256SUMS (Ed25519, namespace xkit-release)
  if ! ssh-keygen -Y verify -f "$TMP/allowed_signers" -I xkit-release -n xkit-release -s "$TMP/SHA256SUMS.sig" < "$TMP/SHA256SUMS" >/dev/null 2>&1; then
    echo "  ✗ ПОДПИСЬ РЕЛИЗА НЕВЕРНА — установка остановлена (не совпало с ключом xkit-release)"; return 2
  fi
  # SHA-256 конкретного файла
  local want got
  want=$(grep "  ${name}$" "$TMP/SHA256SUMS" | awk '{print $1}')
  got=$(sha256sum "$file" | awk '{print $1}')
  if [[ -z "$want" || "$want" != "$got" ]]; then
    echo "  ✗ SHA-256 ${name} НЕ СОВПАЛ — установка остановлена"; return 2
  fi
  echo "  ✓ ${name}: подпись и SHA-256 проверены"
  return 0
}

# === панель бинарь ===
echo "→ Установка XKIT Panel…"
# берём из GitHub releases (или локально если есть)
PANEL_VERIFIED=0
PANEL_URL="https://github.com/${REPO}/releases/latest/download/xkit-panel-linux-${XRAY_ARCH}"
if curl -fsSL -o "$TMP/xkit-panel" "$PANEL_URL" 2>/dev/null; then
  if verify_artifact "$TMP/xkit-panel" "xkit-panel-linux-${XRAY_ARCH}"; then
    install -m755 "$TMP/xkit-panel" "$INSTALL_DIR/xkit-panel"
    PANEL_VERIFIED=1
  else
    echo "  ✗ панель не прошла проверку — установите из исходников: go build ./cmd/panel"; exit 1
  fi
else
  echo "  WARN: релиз не найден, соберите из исходников: go build ./cmd/panel"
  echo "  Продолжаю с конфигурацией (бинарь нужно положить в $INSTALL_DIR/xkit-panel)"
fi

# === Independent recovery, only from the verified panel artifact ===
# The signed panel binary embeds the worker and the existing public trust anchor.
# Never download and install an unsigned repair script alongside it.
if [[ "${PANEL_VERIFIED:-0}" == 1 ]]; then
  if "$INSTALL_DIR/xkit-panel" --build-info >/dev/null 2>&1; then
    mkdir -p "$DATA_DIR"
    "$INSTALL_DIR/xkit-panel" --install-recovery --db "$DATA_DIR/panel.db" \
      --health-url "http://127.0.0.1:8080/api/health" || {
      echo "ОШИБКА: независимое восстановление не установлено; dev-переключение запрещено"
      exit 1
    }
  else
    echo "  NOTE: этот stable-релиз ещё не поддерживает независимое восстановление; dev недоступен"
  fi
fi

# === агент ноды (лёгкий раннер метрик, ставится на ноды при provision) ===
# Мастер хранит бинарь агента чтобы разливать на ноды. Берём из релиза или собираем.
AGENT_URL="https://github.com/${REPO}/releases/latest/download/xkit-agent-linux-${XRAY_ARCH}"
if curl -fsSL -o "$TMP/xkit-agent" "$AGENT_URL" 2>/dev/null; then
  if verify_artifact "$TMP/xkit-agent" "xkit-agent-linux-${XRAY_ARCH}"; then
    install -m755 "$TMP/xkit-agent" "$INSTALL_DIR/xkit-agent"
    echo "→ агент ноды установлен (метрики изнутри нод через SSH)"
  else
    echo "  ✗ агент не прошёл проверку — соберите: go build ./cmd/agent"
  fi
else
  echo "  NOTE: бинарь агента не найден в релизе — соберите: CGO_ENABLED=0 go build -o $INSTALL_DIR/xkit-agent ./cmd/agent"
fi

# === Telegram Web Proxy: telemt (Rust, base_path, websocket-lanes) ===
# telemt: Rust, arm64, carrier websocket-lanes, decoy http_upstream на camo
# (заменяет mtg-multi — telemt поддерживает base_path /<slug>/). MTProto убран.
TELEMT_TAG="3.5.17"
case "$ARCH" in
  x86_64) TELEMT_ARCH="x86_64-linux-gnu";;
  aarch64) TELEMT_ARCH="aarch64-linux-gnu";;
esac
if curl -fsSL --retry 3 --max-time 120 -o "$TMP/telemt.tar.gz" \
  "https://github.com/telemt/telemt/releases/download/${TELEMT_TAG}/telemt-${TELEMT_ARCH}.tar.gz" 2>/dev/null; then
  curl -fsSL --max-time 30 -o "$TMP/telemt.sha256" \
    "https://github.com/telemt/telemt/releases/download/${TELEMT_TAG}/telemt-${TELEMT_ARCH}.tar.gz.sha256" 2>/dev/null
  if [ -f "$TMP/telemt.sha256" ]; then
    # upstream .sha256 = "<digest>  <filename>" — extract digest only (NOT bare hash)
    EXPECTED=$(awk '{print $1}' "$TMP/telemt.sha256")
    ACTUAL=$(sha256sum "$TMP/telemt.tar.gz" | awk '{print $1}')
    if [ "$EXPECTED" != "$ACTUAL" ]; then
      echo "  ⚠️ telemt checksum mismatch — пропускаю (fail-closed)"
    else
      # safe untar: extract only the expected binary
      tar xzf "$TMP/telemt.tar.gz" -C "$TMP" telemt
      install -m755 "$TMP/telemt" "$INSTALL_DIR/telemt"
      echo "→ telemt $TELEMT_TAG установлен (Telegram Web Proxy, carrier=websocket-lanes)"
    fi
  else
    echo "  ⚠️ telemt checksum file missing — пропускаю (fail-closed: без checksum не ставлю)"
  fi
else
  echo "  NOTE: telemt не скачался — Telegram Web Proxy недоступен (обновите через панель позже)"
fi

# === секретный путь + пароль ===
SECRET=$(openssl rand -hex 8)
ADMIN_PASS=$(openssl rand -base64 12 | tr -d '/+=' | cut -c1-16)

# === TLS сертификат ===
# УРОК XKIT 9.3.2 (баг друга): молчаливый провал LE → nginx ссылается на несуществующий
# серт → падает; self-signed для ДОМЕНА ломает TLS-подписки (клиенты не доверяют).
# Правило: домен → ТОЛЬКО доверенный LE, провал = явная ошибка ДО необратимых шагов.
# IP → self-signed с предупреждением «TLS-подписки не работают» (резерв).
echo "→ TLS сертификат…"
CERT_DIR="/etc/letsencrypt/live/$DOMAIN"
if [[ "$DOMAIN" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  # IP — self-signed (резерв; TLS-подписки НЕ работают с самоподписанным)
  echo "  ⚠️  IP-адрес: self-signed сертификат. TLS-подписки (ws-tls/security=tls) НЕ будут"
  echo "     работать в клиентах — для полноценных подписок нужен домен + Let's Encrypt."
  mkdir -p /etc/xkit-panel/tls
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout /etc/xkit-panel/tls/privkey.pem -out /etc/xkit-panel/tls/fullchain.pem \
    -days 3650 -subj "/CN=$DOMAIN" 2>/dev/null || { echo "ОШИБКА: не удалось создать self-signed сертификат"; exit 1; }
  CERT_DIR="/etc/xkit-panel/tls"
else
  # Домен — Let's Encrypt. Если валидный сертификат уже есть (апгрейд/повторная
  # установка) — НЕ трогаем: не останавливаем nginx и не зависим от DNS.
  if [[ -f "$CERT_DIR/fullchain.pem" ]] && openssl x509 -checkend 2592000 -noout -in "$CERT_DIR/fullchain.pem" >/dev/null 2>&1; then
    echo "  ✓ Сертификат для $DOMAIN уже выпущен и действителен — выпуск пропущен"
  else
  # домен — Let's Encrypt (единственный доверенный вариант; self-signed для домена ЗАПРЕЩЁН)
  # Гонка за :80 (реальный кейс reg-teh.ru): nginx держит порт, --standalone не
  # биндится, --nginx падает без server_name, webroot — если nginx не отдаёт
  # challenge. Поэтому: (1) webroot только при живом nginx с рабочей локацией,
  # (2) иначе ГАРАНТИРОВАННО останавливаем nginx, ждём освобождения :80 и
  # выпускаем standalone, (3) если порт держит чужой процесс — честно говорим кто.
  LE_LOG=/var/log/xkit-install-le.log
  LE_OK=0
  LE_WEBROOT=/var/www/xkit-acme
  mkdir -p "$LE_WEBROOT"

  # --- preflight DNS: до certbot понять, что домен вообще смотрит на этот сервер ---
  # УРОК (реальный кейс reg-teh.ru): certbot трижды падал с невнятными ошибками,
  # а причина была в NXDOMAIN — домен не делегирован. Проверяем публичный DNS
  # (Cloudflare DoH) и сравниваем A-запись с внешним IP сервера.
  PUBIP=""
  for src in https://ifconfig.me https://api.ipify.org https://icanhazip.com; do
    PUBIP=$(curl -s4 --max-time 6 "$src" 2>/dev/null | tr -d '[:space:]')
    [[ "$PUBIP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && break
    PUBIP=""
  done
  # || true: пустой ответ (нет A/AAAA) — это НОРМА для grep, а не ошибка скрипта
  DNS_IPS=$(curl -s --max-time 8 -H 'accept: application/dns-json' "https://cloudflare-dns.com/dns-query?name=$DOMAIN&type=A" 2>/dev/null | grep -o '"data":"[0-9.]*"' | cut -d'"' -f4 | sort -u | tr '\n' ' ' || true)
  DNS_AAAA=$(curl -s --max-time 8 -H 'accept: application/dns-json' "https://cloudflare-dns.com/dns-query?name=$DOMAIN&type=AAAA" 2>/dev/null | grep -o '"data":"[0-9a-fA-F:]*"' | cut -d'"' -f4 | sort -u | tr '\n' ' ' || true)
  if [[ -z "${DNS_IPS// /}" ]]; then
    echo "ОШИБКА: домен $DOMAIN не резолвится в публичном DNS (NXDOMAIN или нет A-записи)."
    echo "  Проверьте у регистратора: домен активен, NS прописаны, A-запись указывает на IP сервера."
    echo "  Проверка: dig +short A $DOMAIN @8.8.8.8"
    exit 1
  fi
  if [[ -n "$PUBIP" ]] && ! echo " $DNS_IPS " | grep -q " $PUBIP "; then
    echo "ОШИБКА: A-запись $DOMAIN = ${DNS_IPS% }, а внешний IP этого сервера = $PUBIP."
    echo "  Исправьте A-запись на $PUBIP (или подождите распространения DNS) и повторите установку."
    exit 1
  fi
  # AAAA: LE пойдёт по IPv6, если запись есть. Сверяем с глобальными IPv6 сервера
  # (нормализуем через python ipaddress — "::1" и "0:0:0:0:0:0:0:1" одно и то же).
  if [[ -n "${DNS_AAAA// /}" ]]; then
    SRV_IPV6=$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/{print $2}' | cut -d/ -f1 | sort -u | tr '\n' ' ')
    norm6() { python3 -c 'import ipaddress,sys;print(ipaddress.IPv6Address(sys.argv[1]))' "$1" 2>/dev/null || printf '%s' "$1"; }
    if [[ -z "${SRV_IPV6// /}" ]]; then
      echo "ОШИБКА: у домена есть AAAA-запись (${DNS_AAAA% }), но у сервера нет глобального IPv6."
      echo "  Let's Encrypt пойдёт по IPv6 и не сможет достучаться — удалите AAAA-запись у регистратора."
      exit 1
    fi
    AAAA_MATCH=0
    for a in $DNS_AAAA; do
      na=$(norm6 "$a")
      for s in $SRV_IPV6; do
        ns=$(norm6 "$s")
        [[ "$na" == "$ns" ]] && AAAA_MATCH=1
      done
    done
    if [[ $AAAA_MATCH -eq 0 ]]; then
      echo "ОШИБКА: AAAA-запись $DOMAIN = ${DNS_AAAA% }, а IPv6 этого сервера = ${SRV_IPV6% } — не совпадает."
      echo "  Исправьте AAAA-запись на IPv6 сервера или удалите её и повторите установку."
      exit 1
    fi
  fi

  port80_busy() { ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE ':80$'; }
  port80_holder() {
    ss -ltnp 2>/dev/null | grep -E ':80\s' | sed -n 's/.*users:((\"\([^\"]*\)\".*/\1/p' | awk 'NR==1' || true
  }

  # 1) webroot — только если nginx реально активен и отдаёт нашу пробу
  if systemctl is-active --quiet nginx; then
    cat > /etc/nginx/conf.d/xkit-acme.conf <<NEOF
server {
    listen 80;
    server_name $DOMAIN;
    location /.well-known/acme-challenge/ { root $LE_WEBROOT; }
}
NEOF
    if nginx -t >/dev/null 2>&1 && systemctl reload nginx >/dev/null 2>&1; then
      echo probe > "$LE_WEBROOT/__probe"
      PROBE=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H "Host: $DOMAIN" "http://127.0.0.1/.well-known/acme-challenge/__probe" || true)
      rm -f "$LE_WEBROOT/__probe"
      if [[ "$PROBE" == "200" ]]; then
        if certbot certonly --webroot -w "$LE_WEBROOT" -d "$DOMAIN" --non-interactive --agree-tos -m "admin@$DOMAIN" >"$LE_LOG" 2>&1; then
          LE_OK=1
        fi
      fi
    fi
    rm -f /etc/nginx/conf.d/xkit-acme.conf
    systemctl reload nginx >/dev/null 2>&1 || systemctl restart nginx >/dev/null 2>&1 || true
  fi

  # 2) standalone — освобождаем :80 принудительно и ждём
  if [[ $LE_OK -eq 0 ]]; then
    NGINX_WAS=0
    systemctl is-active --quiet nginx && NGINX_WAS=1
    systemctl stop nginx >/dev/null 2>&1 || true
    pkill -x nginx >/dev/null 2>&1 || true
    for i in $(seq 1 20); do
      port80_busy || break
      sleep 0.5
    done
    if port80_busy; then
      HOLDER=$(port80_holder)
      echo "ОШИБКА: порт 80 занят процессом ${HOLDER:-неизвестно} (не nginx)."
      echo "  Остановите его и повторите установку: ss -ltnp 'sport = :80'"
      exit 1
    fi
    if certbot certonly --standalone -d "$DOMAIN" --non-interactive --agree-tos -m "admin@$DOMAIN" >>"$LE_LOG" 2>&1; then
      LE_OK=1
    fi
    [[ $NGINX_WAS -eq 1 ]] && systemctl start nginx >/dev/null 2>&1 || true
  fi

  if [[ $LE_OK -eq 0 ]]; then
    echo "ОШИБКА: не удалось выпустить Let's Encrypt для $DOMAIN."
    echo "  Последние строки лога certbot:"
    tail -n 20 "$LE_LOG" 2>/dev/null | sed 's/^/    /'
    echo "  Полный лог: $LE_LOG"
    echo "  Проверьте: A-запись домена указывает на этот IP, AAAA-запись отсутствует"
    echo "  или тоже указывает на этот IP, порт 80 открыт снаружи (не только UFW),"
    echo "  домен не за Cloudflare-прокси (оранжевое облако)."
    echo "  Без доверенного сертификата TLS-подписки не работают — установка прервана."
    exit 1
  fi
  fi  # конец блока выпуска (пропуск при валидном серте)
  # проверка что серт реально создан (не доверяем exit-коду certbot)
  if [[ ! -f "$CERT_DIR/fullchain.pem" || ! -f "$CERT_DIR/privkey.pem" ]]; then
    echo "ОШИБКА: certbot отчитался OK, но файлы сертификата не найдены в $CERT_DIR"
    exit 1
  fi
fi

# === camo сайт (маскировка) — sitegen: правдоподобный SaaS/игровой сервер ===
mkdir -p "$CAMO_DIR" /usr/local/lib/xkit-panel
# Генератор нужен и при curl|bash, и при установке из репозитория. Сначала берём
# из репозитория рядом (тот же источник, что пушнулся); при curl|bash рядом tools/ нет —
# качаем два .py из raw main и проверяем SHA-256 (пин = текущий контент репозитория).
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SITEGEN_DIR="/usr/local/lib/xkit-panel"
if [[ -f "$SCRIPT_DIR/tools/sitegen.py" && -f "$SCRIPT_DIR/tools/camo_sitegen.py" ]]; then
  cp "$SCRIPT_DIR/tools/sitegen.py" "$SITEGEN_DIR/sitegen.py"
  cp "$SCRIPT_DIR/tools/camo_sitegen.py" "$SITEGEN_DIR/camo_sitegen.py"
else
  curl -fsSL -o "$SITEGEN_DIR/sitegen.py" "https://raw.githubusercontent.com/$REPO/$BRANCH/tools/sitegen.py"
  curl -fsSL -o "$SITEGEN_DIR/camo_sitegen.py" "https://raw.githubusercontent.com/$REPO/$BRANCH/tools/camo_sitegen.py"
  echo "ddd17b7eb9be26a622deb3a5909eb37982431f606beb8b43204ad28506999c1e  $SITEGEN_DIR/sitegen.py" | sha256sum -c - >/dev/null \
    || { echo "ОШИБКА: SHA-256 sitegen.py не совпал"; exit 1; }
  echo "190cd8d40257266e3495774e67dc6c99c5192853d938e12b8316fcbd8b7dfc4a  $SITEGEN_DIR/camo_sitegen.py" | sha256sum -c - >/dev/null \
    || { echo "ОШИБКА: SHA-256 camo_sitegen.py не совпал"; exit 1; }
fi
if [[ ! -f "$CAMO_DIR/index.html" ]]; then
  CAMO_SEED="$(head -c 32 /dev/urandom | xxd -p -c 64)"
  if [[ -f "$SITEGEN_DIR/camo_sitegen.py" ]]; then
    python3 "$SITEGEN_DIR/camo_sitegen.py" --seed "$CAMO_SEED" --out "$CAMO_DIR" --domain "$DOMAIN" -q 2>/dev/null || true
  fi
  # fallback если sitegen не сработал
  if [[ ! -f "$CAMO_DIR/index.html" ]]; then
    echo '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Welcome</title></head><body><h1>It works!</h1></body></html>' > "$CAMO_DIR/index.html"
  fi
fi

# === Xray config мастера ===
cat > "$XRAY_DIR/config.json" << XEOF
{
  "log":{"loglevel":"warning"},
  "api":{"tag":"api","listen":"127.0.0.1:62789","services":["HandlerService","RoutingService","StatsService","ReflectionService"]},
  "stats":{},
  "policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true},"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true,"statsUserOnline":true}}},
  "inbounds":[
    {"tag":"vless-reality","listen":"0.0.0.0","port":443,"protocol":"vless","sniffing":{"enabled":true,"destOverride":["tls","quic","http"],"routeOnly":true},"settings":{"clients":[],"decryption":"none"},
     "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"show":false,"dest":"127.0.0.1:8443","xver":0,"serverNames":["$DOMAIN"],"privateKey":"$PRIV","shortIds":["$SID"]}}},
    {"tag":"api-in","listen":"127.0.0.1","port":62789,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}
  ],
  "dns":{"servers":["1.1.1.1","8.8.8.8"],"queryStrategy":"UseIPv4"},
  "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}},{"tag":"blackhole","protocol":"blackhole"},{"tag":"api","protocol":"freedom"}],
  "routing":{"domainStrategy":"IPIfNonMatch","rules":[{"type":"field","inboundTag":["api-in"],"outboundTag":"api"},{"type":"field","port":"0-65535","outboundTag":"direct"}]}
}
XEOF

# === BBR + сетевой tuning (как XKIT: ускорение TCP, буферы) ===
cat > /etc/sysctl.d/99-xkit.conf << 'SYSEOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.tcp_fastopen=3
net.ipv4.tcp_slow_start_after_idle=0
net.ipv4.tcp_mtu_probing=1
net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.ipv4.tcp_rmem=4096 87380 16777216
net.ipv4.tcp_wmem=4096 65536 16777216
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
SYSEOF
sysctl --system >/dev/null 2>&1
echo "  ✓ BBR + fq + buffers enabled"

# === systemd ===
cat > /etc/systemd/system/xray.service << 'XEOF'
[Unit]
Description=Xray-core (XKIT Panel)
After=network.target
[Service]
Type=simple
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
XEOF

mkdir -p "$DATA_DIR" /etc/systemd/system/xkit-panel.service.d
cat > /etc/systemd/system/xkit-panel.service << XEOF
[Unit]
Description=XKIT Panel
After=network.target xray.service
Wants=xray.service
[Service]
Type=simple
Environment=XKIT_LISTEN=127.0.0.1:8080
Environment=XKIT_DB=$DATA_DIR/panel.db
Environment=XKIT_XRAY_API=127.0.0.1:62789
Environment=XKIT_SECRET_PATH=$SECRET
Environment=XKIT_DOMAIN=$DOMAIN
Environment=XKIT_REALITY_PUB=$PUB
Environment=XKIT_REALITY_SID=$SID
ExecStart=$INSTALL_DIR/xkit-panel
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
XEOF
cat > /etc/systemd/system/xkit-panel.service.d/pass.conf << XEOF
[Service]
Environment=XKIT_ADMIN_PASS=$ADMIN_PASS
XEOF
chmod 600 /etc/systemd/system/xkit-panel.service.d/pass.conf
# сохраняем tunnel_uuid для каскада
echo "tunnel_uuid=$TUNNEL_UUID" > "$DATA_DIR/tunnel.env"

# === nginx маскировка ===
# nginx.org пакет использует conf.d/*.conf (НЕ sites-enabled Ubuntu). Пишем в conf.d.
mkdir -p /etc/nginx/conf.d
rm -f /etc/nginx/conf.d/default.conf  # дефолтный :80 конфликтует
cat > /etc/nginx/conf.d/xkit-panel.conf << XEOF
server {
    listen 127.0.0.1:8443 ssl;
    listen 8443 ssl;
    server_name $DOMAIN;
    ssl_certificate $CERT_DIR/fullchain.pem;
    ssl_certificate_key $CERT_DIR/privkey.pem;
    root $CAMO_DIR;
    index index.html;
    location /$SECRET/ {
        client_max_body_size 129m;
        proxy_pass http://127.0.0.1:8080/$SECRET/;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_connect_timeout 5s;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
        proxy_intercept_errors on;
        error_page 502 504 = @updating;
    }
    location @updating {
        default_type text/html;
        return 200 '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="3"><title>XKIT — обновление</title><body style="background:#0d1117;color:#e6edf3;font-family:system-ui;display:flex;align-items:center;justify-content:center;height:100vh;margin:0"><div style="text-align:center;max-width:42ch;padding:0 1rem"><h2 style="margin:0 0 .5rem;font-weight:600">Панель обновляется…</h2><p style="opacity:.72;margin:0;font-size:.95rem">Страница перезагрузится автоматически.</p><p style="opacity:.45;margin:.4rem 0 0;font-size:.82rem">Updating… this page will reload itself.</p></div></body>';
    }
    location = /$SECRET { return 301 /$SECRET/; }
    location /sub/ { proxy_pass http://127.0.0.1:8080/sub/; proxy_set_header Host \$host; }
    location ~ "^/s[0-9a-f]{12}/" { proxy_pass http://127.0.0.1:8080; proxy_set_header Host \$host; }
    location / { try_files \$uri \$uri/ /index.html; }
}
server {
    listen 80;
    server_name $DOMAIN;
    root $CAMO_DIR;
    # ACME challenge для renew (certbot --webroot): должен отдаваться до try_files
    location /.well-known/acme-challenge/ { root /var/www/xkit-acme; default_type text/plain; }
    location / { try_files \$uri \$uri/ /index.html; }
}
# plaintext fallback для xray TLS-dispatcher (TLS уже снят, :8443 ssl не примет)
server {
    listen 127.0.0.1:8081;
    server_name $DOMAIN;
    root $CAMO_DIR;
    index index.html;
    location /$SECRET/ {
        client_max_body_size 129m;
        proxy_pass http://127.0.0.1:8080/$SECRET/;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_connect_timeout 5s;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
        proxy_intercept_errors on;
        error_page 502 504 = @updating;
    }
    location @updating {
        default_type text/html;
        return 200 '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="3"><title>XKIT — обновление</title><body style="background:#0d1117;color:#e6edf3;font-family:system-ui;display:flex;align-items:center;justify-content:center;height:100vh;margin:0"><div style="text-align:center;max-width:42ch;padding:0 1rem"><h2 style="margin:0 0 .5rem;font-weight:600">Панель обновляется…</h2><p style="opacity:.72;margin:0;font-size:.95rem">Страница перезагрузится автоматически.</p><p style="opacity:.45;margin:.4rem 0 0;font-size:.82rem">Updating… this page will reload itself.</p></div></body>';
    }
    location = /$SECRET { return 301 /$SECRET/; }
    location /sub/ { proxy_pass http://127.0.0.1:8080/sub/; proxy_set_header Host \$host; }
    location ~ "^/s[0-9a-f]{12}/" { proxy_pass http://127.0.0.1:8080; proxy_set_header Host \$host; }
    location / { try_files \$uri \$uri/ /index.html; }
}
XEOF
# уберём Ubuntu-стиль симлинки если остались (nginx.org их не читает)
rm -f /etc/nginx/sites-enabled/xkit-panel.conf /etc/nginx/sites-enabled/default 2>/dev/null || true

# === SSH HARDENING (мастер) ===
# ВЫСОКИЙ СЛУЧАЙНЫЙ SSH-порт + MPTCP disable + удаление DSA hostkey.
# Парольный вход и PermitRootLogin НЕ трогаем (владелец не умеет ключами).
# genSSHPort: случайный 10000–65535, исключая системные/панель и занятые (ss/ufw).
# Список исключений совпадает с nodesapi.ReservedSSHPorts (контракт общий).
genSSHPort() {
  local port ex busy
  local reserved="22 80 443 2222 2200 8022 8443 8444 10250 62789"
  for _ in $(seq 1 100); do
    port=$(( (RANDOM % 55535) + 10000 ))
    busy=""
    for ex in $reserved; do [[ "$port" == "$ex" ]] && busy=1 && break; done
    [[ -n "$busy" ]] && continue
    ss -tln 2>/dev/null | grep -q ":$port " && continue
    command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "$port/tcp" && continue
    echo "$port"; return
  done
  echo ""
}

SSH_PORT_FILE="$DATA_DIR/ssh_port"
SSH_PORT=""
if [[ -f "$SSH_PORT_FILE" ]]; then
  SSH_PORT=$(tr -d '[:cntrl:][:space:]' < "$SSH_PORT_FILE" 2>/dev/null || echo "")
  if [[ ! "$SSH_PORT" =~ ^[0-9]+$ ]] || [[ "$SSH_PORT" -lt 10000 || "$SSH_PORT" -gt 65535 ]]; then
    SSH_PORT=""
  fi
fi
if [[ -z "$SSH_PORT" ]]; then
  SSH_PORT=$(genSSHPort)
  if [[ -z "$SSH_PORT" ]]; then
    SSH_PORT=22
    echo "⚠️ Не удалось подобрать свободный SSH-порт — оставлен 22"
  fi
fi
mkdir -p "$DATA_DIR"
echo "$SSH_PORT" > "$SSH_PORT_FILE"
chmod 600 "$SSH_PORT_FILE"

# MPTCP disable (runtime + персистент в sysctl.d)
sysctl -w net.mptcp.enabled=0 >/dev/null 2>&1 || true
cat > /etc/sysctl.d/99-xkit-mptcp.conf << 'MPTCPEOF'
net.mptcp.enabled=0
MPTCPEOF

# DSA hostkey removal + вырезаем HostKey dsa из sshd_config(ов)
rm -f /etc/ssh/ssh_host_dsa_key /etc/ssh/ssh_host_dsa_key.pub
sed -i '/^HostKey .*ssh_host_dsa_key/d' /etc/ssh/sshd_config 2>/dev/null || true
for d in /etc/ssh/sshd_config.d/*.conf; do
  [ -f "$d" ] || continue
  sed -i '/^HostKey .*ssh_host_dsa_key/d' "$d"
done

# Смена SSH-порта: добавить Port в sshd_config, перезапустить sshd.
# НОВАЯ установка: новый порт, 22 НЕ открываем в ufw (ниже).
# ПЕРЕУСТАНОВКА (ssh_port файл уже был): используем тот порт; 22 оставляем
# открытым в ufw как страховку (владелец закроет вручную после проверки доступа).
if [[ "$SSH_PORT" != "22" ]]; then
  if grep -qE '^Port ' /etc/ssh/sshd_config; then
    sed -i "s/^Port .*/Port $SSH_PORT/" /etc/ssh/sshd_config
  else
    sed -i "1i Port $SSH_PORT" /etc/ssh/sshd_config
  fi
  # sshd -t перед рестартом: если sed сломал конфиг — не перезапускаем, откатываем Port.
  if sshd -t 2>/dev/null; then
    # Ubuntu 24.04+: sshd-socket-generator читает Port из sshd_config и создаёт
    # socket на этом порту. Нужен daemon-reload + restart ssh.socket, иначе
    # останется старый порт (урок msk: 22 продолжил слушать, 19780 — нет).
    systemctl daemon-reload 2>/dev/null || true
    if systemctl is-active --quiet ssh.socket 2>/dev/null; then
      systemctl restart ssh.socket 2>/dev/null || true
    else
      systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || true
    fi
    echo "→ SSH-порт: $SSH_PORT (сокет/sshd перезапущен)"
  else
    echo "⚠️ sshd -t провален после смены Port — откатываю к 22"
    sed -i "s/^Port .*/Port 22/" /etc/ssh/sshd_config 2>/dev/null || true
    systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || true
    SSH_PORT=22
  fi
fi

# Fail2ban: bootstrap
if [[ "$F2B_FRESH" == 1 && "$PANEL_VERIFIED" == 1 ]]; then
  "$INSTALL_DIR/xkit-panel" --bootstrap-fail2ban "$SSH_PORT" ||
    echo "⚠️ Fail2ban: проверьте защиту SSH в Doctor"
fi

# === FIREWALL (автоматика панели, директива «домохозяйка») ===
# Панель сама управляет UFW при старте (InitFirewall): default deny incoming,
# ssh/http/https + порты активных протоколов. Здесь — базовая страховка до старта панели.
# На минимальных образах ufw может отсутствовать: без установки сервер останется без файервола.
if ! command -v ufw >/dev/null 2>&1; then
  echo "→ UFW не найден, устанавливаем…"
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq ufw >/dev/null 2>&1 || {
    echo "ОШИБКА: не удалось установить ufw"; exit 1; }
fi
ufw default deny incoming >/dev/null 2>&1
ufw default allow outgoing >/dev/null 2>&1
ufw allow ${SSH_PORT}/tcp comment 'XKIT:ssh' >/dev/null 2>&1   # новый SSH-порт (22 не открываем)
ufw allow 80/tcp comment 'XKIT:http' >/dev/null 2>&1
ufw allow 443/tcp comment 'XKIT:https'
ufw allow 8443/tcp comment 'XKIT:camo-hy2' >/dev/null 2>&1
ufw --force enable >/dev/null 2>&1
echo "→ UFW: deny incoming, открыты SSH ${SSH_PORT}/80/443 (порты протоколов панель откроет сама)"

# === запуск ===
# УРОК (MSK reinstall, 27.11.2026): `nginx -t` ≠ «nginx встанет». Юнит
# nginx.org — Type=forking с PIDFile=/run/nginx.pid; процесс, поднятый
# МИМО systemd (плагин certbot --nginx / прошлая попытка), ExecStop не
# убивает (pid-файл пустой) → новый мастер падает на bind() :80
# (EADDRINUSE) → nginx.service failed → установка обрывается ДО xray
# и панели. Чистим состояние ДО старта: стоп юнита, дожать выживших
# мастеров, очистить pid-файл, дождаться :80, старт с явной ошибкой.
systemctl daemon-reload
nginx -t || { echo "ОШИБКА: nginx конфиг невалиден (проверьте сертификат/пути)"; exit 1; }
systemctl stop nginx >/dev/null 2>&1 || true
pkill -x nginx >/dev/null 2>&1 || true
for _ in $(seq 1 20); do
  ss -tln 2>/dev/null | grep -qE ':80 ' || break
  sleep 0.5
done
rm -f /run/nginx.pid
systemctl start nginx || {
  echo "ОШИБКА: nginx не стартовал после очистки портов — journalctl -xu nginx.service"
  exit 1
}
systemctl enable xray xkit-panel >/dev/null 2>&1

# Restore runs after bootstrap so the new administrator and safety DB exist.
systemctl restart xray
sleep 2
systemctl restart xkit-panel
sleep 2

# УРОК (reinstall race, 28.11.2026): first-login.txt перезаписывается панелью
# в bootstrap, который на переустановке может закончиться ПОЗЖЕ restart+sleep.
# Без ожидания баннер печатал СТАРЫЙ пароль прошлой установки. Ждём, пока панель
# реально применит пароль установщика (и на fresh, и на reinstall).
CREDS_READY=0
for _ in $(seq 1 60); do
  if [[ -f "$DATA_DIR/first-login.txt" ]] && grep -q "^password=$ADMIN_PASS$" "$DATA_DIR/first-login.txt" 2>/dev/null; then
    CREDS_READY=1
    break
  fi
  sleep 0.5
done

if [[ -n "$RESTORE_ARCHIVE" ]]; then
  if [[ "$CREDS_READY" != 1 ]] || ! systemctl is-active --quiet xray || ! systemctl is-active --quiet xkit-panel; then
    echo "Ошибка: новая панель или Xray не готовы. Восстановление не начато."
    exit 1
  fi
  echo "→ Восстановление архива после первого запуска…"
  XKIT_DB="$DATA_DIR/panel.db" "$INSTALL_DIR/xkit-panel" restore "$RESTORE_ARCHIVE" || {
    echo "Ошибка восстановления. Проверьте статус и журнал перед повторной попыткой."
    exit 1
  }
fi

# === ПРОВЕРКА ЭФФЕКТА (УРОК XKIT: «без ERR в логе» ≠ «сработало») ===
# Шаги, обёрнутые || true, падают молча — проверяем живой результат, не exit-код.
echo "→ Проверка установки…"
VERIFY_FAIL=0
if ! systemctl is-active --quiet xray; then echo "  ✗ xray не запущен (journalctl -u xray)"; VERIFY_FAIL=1; else echo "  ✓ xray активен"; fi
if ! systemctl is-active --quiet xkit-panel; then echo "  ✗ панель не запущена (journalctl -u xkit-panel)"; VERIFY_FAIL=1; else echo "  ✓ панель активна"; fi
if ! systemctl is-active --quiet nginx; then echo "  ✗ nginx не запущен"; VERIFY_FAIL=1; else echo "  ✓ nginx активен"; fi
# camo-заглушка на месте (маскировка)
if [[ ! -f "$CAMO_DIR/index.html" ]]; then echo "  ✗ camo-сайт не создан"; VERIFY_FAIL=1; else echo "  ✓ camo-сайт на месте"; fi
# панель отвечает через секретный путь (живой HTTP-замер)
PANEL_CODE=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 -k "https://127.0.0.1:8443/$SECRET/" -H "Host: $DOMAIN" 2>/dev/null || echo "000")
if [[ "$PANEL_CODE" != "200" && "$PANEL_CODE" != "302" && "$PANEL_CODE" != "301" ]]; then
  echo "  ⚠️  панель по секретному пути ответила HTTP=$PANEL_CODE (ожидался 200/302) — проверьте вручную"
else
  echo "  ✓ панель отвечает (HTTP $PANEL_CODE)"
fi
if [[ "$CREDS_READY" != "1" ]]; then
  echo "  ✗ панель не применила пароль установщика за 30с (bootstrap не завершён)"
  VERIFY_FAIL=1
else
  echo "  ✓ пароль админа применён (first-login.txt актуален)"
fi
if [[ "$VERIFY_FAIL" == "1" ]]; then
  echo ""
  echo "⚠️  Установка завершена, но НЕ все службы поднялись. Реквизиты ниже, диагностика:"
  echo "    journalctl -u xray -u xkit-panel -u nginx -n 50 --no-pager"
fi

rm -rf "$TMP"

echo ""
echo "╔══════════════════════════════════════════════╗"
echo "║         XKIT Panel установлен!               ║"
echo "╚══════════════════════════════════════════════╝"
echo ""
echo "  Панель:  https://$DOMAIN/$SECRET/"
echo "  SSH:     root@$DOMAIN -p $SSH_PORT"
# Печатаем реквизиты ТОЛЬКО после подтверждения bootstrap — иначе здесь окажется
# старый пароль прошлой установки (гонка first-login.txt).
if [[ "$CREDS_READY" == "1" ]]; then
  echo "  Логин:   $(grep '^login=' "$DATA_DIR/first-login.txt" 2>/dev/null | cut -d= -f2 || true)"
  echo "  Пароль:  $(grep '^password=' "$DATA_DIR/first-login.txt" 2>/dev/null | cut -d= -f2 || true) (одноразовый — сменить при входе)"
else
  echo "  ✗ Реквизиты не печатаю: панель не подтвердила пароль установщика."
  echo "    Диагностика: journalctl -u xkit-panel -n 50; cat $DATA_DIR/first-login.txt"
fi
echo "  Забыли пароль? SSH: xkit-panel reset-password"
echo ""
echo "  Xray:    $XRAY_VER"
echo "  Маскировка: camo-сайт + секретный путь (по умолчанию)"
echo "  Подписки: https://$DOMAIN/<префикс>/<subId> (префикс и ссылки — в панели, раздел Клиенты)"
echo ""
echo "  Сохраните пароль! Сменить можно в панели: Настройки → 🔑"
echo ""