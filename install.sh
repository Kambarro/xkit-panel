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
# Только точная пара установщика и сборки. Никакого выбора DEV из окружения.
DEV_TAG='v2.1.4-dev.2'
DEV_MAIN='v2.1.3'
if [[ ${1:-} == --dev && $# == 2 && $2 == "$DEV_TAG" ]]; then
  BRANCH=$DEV_TAG
  shift 2
elif [[ $# != 0 && ( ${1:-} != --restore || $# != 2 ) ]]; then
  echo "Установка: без аргументов (MAIN), --restore <архив> или --dev $DEV_TAG (чистый тестовый VPS)" >&2
  exit 1
fi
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

if [[ $BRANCH != main ]]; then
  [[ $F2B_FRESH == 1 ]] || { echo 'DEV: требуется чистый VPS. Для обновления используйте панель.' >&2; exit 1; }
  for path in "$INSTALL_DIR/xkit-agent" /usr/local/lib/xkit-panel /etc/xkit-panel /etc/systemd/system/xkit-panel.service.d /etc/nginx/conf.d/xkit-panel.conf; do
    [[ ! -e $path && ! -L $path ]] || { echo "DEV: найдена предыдущая установка: $path" >&2; exit 1; }
  done
  echo "→ Тестовая установка $DEV_TAG с точкой возврата на MAIN $DEV_MAIN"
  trap 'rc=$?; echo "Установка DEV прервана (код $rc), строка $LINENO. Сохраните SSH-сессию и проверьте состояние панели перед повтором." >&2' ERR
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

# === архитектура ===
ARCH=$(uname -m)
case "$ARCH" in
  x86_64) XRAY_ARCH="64";;
  aarch64) XRAY_ARCH="arm64-v8a";;
  *) echo "Неподдерживаемая архитектура: $ARCH"; exit 1;;
esac

TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT
# === проверка комплектов ===
# === верификация релиза (SHA-256 + Ed25519 подпись, принцип «не доверяй — проверяй») ===
# Публичный ключ подписи — в репо assets/allowed_signers. Не совпало → отказ установки.
verify_artifact() {
  local file="$1" name="$2" cache="${3:-$TMP}"
  local base="${4:-https://github.com/${REPO}/releases/latest/download}"
  local raw="https://raw.githubusercontent.com/${REPO}/main/assets"
  # SHA256SUMS + подпись + allowed_signers (кешируем в TMP)
  [[ -f "$cache/SHA256SUMS" ]] || curl -fsSL -o "$cache/SHA256SUMS" "$base/SHA256SUMS" 2>/dev/null || return 1
  [[ -f "$cache/SHA256SUMS.sig" ]] || curl -fsSL -o "$cache/SHA256SUMS.sig" "$base/SHA256SUMS.sig" 2>/dev/null || return 1
  [[ -f "$TMP/allowed_signers" ]] || curl -fsSL -o "$TMP/allowed_signers" "$raw/allowed_signers" 2>/dev/null || return 1
  # подпись файла SHA256SUMS (Ed25519, namespace xkit-release)
  if ! ssh-keygen -Y verify -f "$TMP/allowed_signers" -I xkit-release -n xkit-release -s "$cache/SHA256SUMS.sig" < "$cache/SHA256SUMS" >/dev/null 2>&1; then
    echo "  ✗ ПОДПИСЬ РЕЛИЗА НЕВЕРНА — установка остановлена (не совпало с ключом xkit-release)"; return 2
  fi
  # SHA-256 конкретного файла
  local want got
  want=$(awk -v name="$name" 'NF==2 && $2==name {print $1}' "$cache/SHA256SUMS")
  got=$(sha256sum "$file" | awk '{print $1}')
  if [[ -z "$want" || "$want" != "$got" ]]; then
    echo "  ✗ SHA-256 ${name} НЕ СОВПАЛ — установка остановлена"; return 2
  fi
  echo "  ✓ ${name}: подпись и SHA-256 проверены"
  return 0
}

DEV_PANEL=''
DEV_AGENT=''
if [[ $BRANCH != main ]]; then
  # Не начинаем установку при неполном выпуске. Для MAIN и DEV — разные манифесты.
  DEV_PANEL="$TMP/dev/xkit-panel"
  DEV_AGENT="$TMP/dev/xkit-agent"
  mkdir -m700 "$TMP/dev"
  for tag in "$DEV_MAIN" "$DEV_TAG"; do
    cache=$TMP channel=main
    if [[ $tag == "$DEV_TAG" ]]; then cache="$TMP/dev"; channel=dev; fi
    base="https://github.com/$REPO/releases/download/$tag"
    for component in xkit-panel xkit-agent; do
      asset="$component-linux-$XRAY_ARCH"
      curl -fsSL --max-time 300 --retry 2 -o "$cache/$component" "$base/$asset"
      verify_artifact "$cache/$component" "$asset" "$cache" "$base"
    done
    chmod 700 "$cache/xkit-panel"
    "$cache/xkit-panel" --build-info | python3 -I -c 'import json,re,sys
b = json.load(sys.stdin)
if not (b.get("channel") == sys.argv[1] and b.get("version") == sys.argv[2] and
        b.get("dirty") is False and b.get("protocol") == 1 and re.fullmatch("[0-9a-f]{40}", b.get("commit", ""))):
    sys.exit("ОШИБКА: версия, канал или метка сборки не совпадают")' "$channel" "${tag#v}"
  done
  # Независимый Recovery переключает панель, но не агент. Для этой схемы
  # нужен один агент, подтверждённый обоими подписанными манифестами.
  cmp -s "$TMP/xkit-agent" "$DEV_AGENT" || {
    echo 'DEV: агенты MAIN и DEV различаются. Совместное восстановление не подтверждено.' >&2
    exit 1
  }
fi
# === конец проверки комплектов ===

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
# ИНВАРИАНТ: версия xray = xrayPinnedVersion в internal/api/system_update.go
# (= xray-core в go.mod панели). latest ЗАПРЕЩЁН: новое ядро меняет wire-format
# gRPC (routing geodata 26.11.x) и молча ломает ReplaceRules у собранной панели.
XRAY_PIN="26.12.22"
case "$XRAY_ARCH" in
  64) XRAY_SHA256=70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e;;
  arm64-v8a) XRAY_SHA256=8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6;;
  *) exit 1;;
esac
curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 -C - --max-time 600 \
  -o "$TMP/xray.zip" "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_PIN}/Xray-linux-${XRAY_ARCH}.zip" \
  || { echo "ОШИБКА: не удалось скачать Xray с GitHub (сеть/троттлинг). Повторите позже."; exit 1; }
XRAY_SUM=$(sha256sum "$TMP/xray.zip")
[[ "${XRAY_SUM%% *}" == "$XRAY_SHA256" ]] || {
  echo "ОШИБКА: контрольная сумма архива Xray не совпадает. Установка остановлена." >&2
  exit 1
}
unzip -o -q "$TMP/xray.zip" xray -d "$TMP" || { echo "ОШИБКА: архив Xray повреждён"; exit 1; }
# TMP может быть noexec; проверяем рядом с целью до атомарной замены.
(
  candidate=$(mktemp "$INSTALL_DIR/.xray.XXXXXX")
  trap 'rm -f -- "$candidate"' EXIT
  install -m755 "$TMP/xray" "$candidate"
  XRAY_VER=$("$candidate" version 2>/dev/null | awk 'NR==1{print $2}')
  [[ "$XRAY_VER" == "$XRAY_PIN" ]] || { echo "ОШИБКА: неверная версия Xray" >&2; exit 1; }
  mv -fT "$candidate" "$INSTALL_DIR/xray"
)
XRAY_VER=$XRAY_PIN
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

# === панель бинарь ===
echo "→ Установка XKIT Panel…"
# берём из GitHub releases (или локально если есть)
PANEL_VERIFIED=0
PANEL_URL="https://github.com/${REPO}/releases/latest/download/xkit-panel-linux-${XRAY_ARCH}"
if [[ -n $DEV_PANEL ]]; then
  # Recovery и исходная БД создаются только настоящей подписанной MAIN.
  install -m755 "$TMP/xkit-panel" "$INSTALL_DIR/xkit-panel"
  PANEL_VERIFIED=1
elif curl -fsSL -o "$TMP/xkit-panel" "$PANEL_URL" 2>/dev/null; then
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
if [[ -n $DEV_PANEL ]]; then
  install -m755 "$DEV_AGENT" "$INSTALL_DIR/xkit-agent"
  cmp -s "$TMP/xkit-agent" "$INSTALL_DIR/xkit-agent"
elif curl -fsSL -o "$TMP/xkit-agent" "$AGENT_URL" 2>/dev/null; then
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
if [[ $BRANCH == main && -f "$SCRIPT_DIR/tools/sitegen.py" && -f "$SCRIPT_DIR/tools/camo_sitegen.py" ]]; then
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
        location /$SECRET/api/ {
            proxy_pass http://127.0.0.1:8080/$SECRET/api/;
            proxy_intercept_errors off;
            error_page 502 = @api_502;
            error_page 504 = @api_504;
        }
    }
    location @api_502 {
        default_type application/json;
        return 502 '{"error":"Bad Gateway"}';
    }
    location @api_504 {
        default_type application/json;
        return 504 '{"error":"Gateway Timeout"}';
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
        location /$SECRET/api/ {
            proxy_pass http://127.0.0.1:8080/$SECRET/api/;
            proxy_intercept_errors off;
            error_page 502 = @api_502;
            error_page 504 = @api_504;
        }
    }
    location @api_502 {
        default_type application/json;
        return 502 '{"error":"Bad Gateway"}';
    }
    location @api_504 {
        default_type application/json;
        return 504 '{"error":"Gateway Timeout"}';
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
# На минимальных образах ufw может отсутствовать: без установки сервер останется без файервола.
if ! command -v ufw >/dev/null 2>&1; then
  echo "→ UFW не найден, устанавливаем…"
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq ufw >/dev/null 2>&1 || {
    echo "ОШИБКА: не удалось установить ufw"; exit 1; }
fi
mkdir -p "$DATA_DIR"
# genSSHPort: случайный 10000–65535, исключая системные/панель и занятые (ss/ufw).
# Список исключений совпадает с nodesapi.ReservedSSHPorts (контракт общий).
genSSHPort() {
  local port
  for _ in $(seq 1 100); do
    port=$(( ((RANDOM << 15 | RANDOM) % 55536) + 10000 ))
    masterSSHValidTarget "$port" || continue
    ss -tln 2>/dev/null | grep -q ":$port " && continue
    command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "$port/tcp" && continue
    echo "$port"; return
  done
  echo ""
}

masterSSHValidTarget() {
  [[ $1 =~ ^[1-9][0-9]{4}$ && $1 -le 65535 && $1 != 10250 && $1 != 62789 ]]
}

# Проверяем обмен ключами без входа; одного LISTEN или TCP connect недостаточно.
masterSSHKeys() {
  local keys attempt host
  local -a hosts
  mapfile -t hosts < <(awk -v p="$1" '
    $1=="listenaddress" && $2 ~ (":" p "$") {
      sub(/:[0-9]+$/, "", $2); gsub(/[][]/, "", $2)
      if ($2=="0.0.0.0" || $2=="*") $2="127.0.0.1"
      if ($2=="::") $2="::1"
      print $2
    }' <<< "$effective")
  if [[ $effective != *listenaddress* ]]; then hosts=(127.0.0.1 ::1); fi
  for attempt in 1 2 3; do
    for host in "${hosts[@]}"; do
      [[ $host =~ ^[0-9a-fA-F:.]+$ ]] || continue
      if keys=$(ssh-keyscan -T 3 -p "$1" "$host" 2>/dev/null |
          awk 'NF>=3 && $2 ~ /^(ssh-|ecdsa-)/ {print $2,$3}' | sort -u) && [[ -n $keys ]]; then
        printf '%s\n' "$keys"
        return 0
      fi
    done
    sleep 1
  done
  echo "ОШИБКА: локальный SSH на порту $1 не отвечает" >&2
  return 1
}

# Только адрес хоста, не сеть, имя, wildcard или параметр командной строки.
masterSSHPeer() {
  python3 -I -c 'import ipaddress, sys
try:
    src, sport, dst, port = sys.argv[1].split()
    ip = ipaddress.ip_address(src)
    if (port != "22" or not 1 <= int(sport) <= 65535 or "%" in src or
        ip.version != ipaddress.ip_address(dst).version or ip.is_unspecified or
        ip.is_multicast or ip.is_loopback or getattr(ip, "ipv4_mapped", None)):
        sys.exit(1)
    print(ip)
except ValueError:
    sys.exit(1)' "${SSH_CONNECTION:-}"
}

# SSH_CONNECTION может остаться от прошлой сессии (например, в tmux).
# Сверяем оба конца соединения и процесс sshd в цепочке текущего установщика.
masterSSHSession() {
  local sockets
  sockets=$(ss -Htnp state established 'sport = :22') || return 1
  python3 -I -c 'import ipaddress, os, re, sys

def endpoint(text):
    host, port = text.rsplit(":", 1)
    ip = ipaddress.ip_address(host.strip("[]"))
    return getattr(ip, "ipv4_mapped", None) or ip, port

src, sport, dst, port = sys.argv[1].split()
parents = set()
pid = os.getppid()
while pid > 0 and pid not in parents:
    parents.add(pid)
    with open(f"/proc/{pid}/status") as f:
        pid = int(next(line.split()[1] for line in f if line.startswith("PPid:")))
for row in sys.stdin:
    fields = row.split()
    if len(fields) < 5 or not any(int(p) in parents for p in re.findall(r"\(\"sshd(?:-session)?\",pid=(\d+),", row)):
        continue
    if (endpoint(fields[2]) == (ipaddress.ip_address(dst), port) and
        endpoint(fields[3]) == (ipaddress.ip_address(src), sport)):
        sys.exit(0)
sys.exit(1)' "$SSH_CONNECTION" <<< "$sockets"
}

# show added объединяет IPv4 и IPv6. Доступ подтверждает только реальная
# строка ALLOW IN того же семейства, без условий на интерфейс или назначение.
masterSSHKnownACL() {
  local profile=''
  if [[ -z $peer ]] || ! masterSSHSession; then
    echo 'не подтверждена текущая SSH-сессия' >&2; return 1
  fi
  masterSSHDefaults || { echo 'нестандартная политика или выключен IPv6' >&2; return 1; }
  if [[ $rules == *OpenSSH* ]]; then
    profile=$(LC_ALL=C ufw app info OpenSSH) || { echo 'профиль OpenSSH недоступен' >&2; return 1; }
  fi
  python3 -I -c 'import ipaddress, re, sys
peer = ipaddress.ip_address(sys.argv[1])
status, rules, profile = sys.argv[2:]
if profile and (not profile.startswith("Profile: OpenSSH\n") or
                profile.count("\nPort:") != 1 or profile.split("\nPort:", 1)[1].split() != ["22/tcp"]):
    sys.exit("профиль OpenSSH должен разрешать только 22/tcp")
expected, ssh = set(), []
defaults = 0
for line in status.splitlines()[1:]:
    text = " ".join(line.partition("#")[0].split())
    if text in ("", "To Action From", "-- ------ ----") or text.startswith(("Logging:", "New profiles:")):
        continue
    if re.fullmatch(r"Default: deny \(incoming\), allow \(outgoing\)(, (disabled|deny) \(routed\))?", text):
        defaults += 1
        continue
    dst, sep, src = text.partition(" ALLOW IN ")
    if not sep:
        sys.exit("нестандартная политика или правило вместо ALLOW IN")
    if src == "Anywhere (v6)":
        if not dst.endswith((" (v6)", " (v6))")):
            sys.exit("неясное семейство правила IPv6")
        dst = dst.replace(" (v6)", "")
    app = dst in ("22/tcp (OpenSSH)", "OpenSSH")
    if app and not profile:
        sys.exit("не проверен профиль OpenSSH")
    if not app and not re.fullmatch(r"22/tcp|(?:80|443|8443)(?:/tcp)?", dst):
        sys.exit("нестандартный порт, профиль или ограничение UFW")
    if src in ("Anywhere", "Anywhere (v6)"):
        net = ipaddress.ip_network("::/0" if src.endswith("(v6)") else "0.0.0.0/0")
        expected.add("ufw allow " + ("OpenSSH" if app else dst))
    else:
        try:
            net = ipaddress.ip_network(src)
        except ValueError:
            sys.exit("нестандартный источник UFW")
        spec = "app OpenSSH" if app else "port " + dst.replace("/tcp", " proto tcp")
        expected.add(f"ufw allow from {src} to any {spec}")
    if app or dst == "22/tcp":
        ssh.append(net)
added = [r.partition(" comment ")[0] for r in rules.splitlines()[1:] if r.strip()]
if defaults != 1 or sorted(expected) != sorted(added):
    sys.exit("правила UFW не согласуются с активной политикой")
if not any(peer in net for net in ssh):
    sys.exit("IP текущей сессии не входит в разрешённую область")
if any(a.version == b.version and a.overlaps(b) for i,a in enumerate(ssh) for b in ssh[:i]):
    sys.exit("пересекаются разрешения SSH")' "$peer" "$status" "$rules" "$profile"
}

# Не меняем политики даже временно. При IPV6=no резервный 22 на IPv6
# окажется доступен в обход UFW. Не исполняем defaults как shell-код.
masterSSHDefaults() {
  awk '
    /^[[:space:]]*#/ {next}
    /^[[:space:]]*IPV6=/ {v++; if ($0 !~ /^IPV6=(yes|"yes")$/) bad=1}
    /^[[:space:]]*DEFAULT_INPUT_POLICY=/ {i++; if ($0 !~ /^DEFAULT_INPUT_POLICY=(DROP|"DROP")$/) bad=1}
    /^[[:space:]]*DEFAULT_OUTPUT_POLICY=/ {o++; if ($0 !~ /^DEFAULT_OUTPUT_POLICY=(ACCEPT|"ACCEPT")$/) bad=1}
    END {exit bad || v!=1 || i!=1 || o!=1}' /etc/default/ufw
}

# Как в worker ноды: CLI не умеет «удалить, только если комментарий тот же».
# Проверяем снимок под штатным lock UFW, до создания frontend не читаем кеш.
masterSSHActiveWrite() {
  LC_ALL=C /usr/bin/python3 -I -c 'import gettext, sys
from ufw.frontend import UFWFrontend, parse_command
from ufw.util import create_lock, release_lock
sys.argv[0] = "/usr/sbin/ufw"
gettext.install("ufw")
lock = create_lock(lockfile="/run/ufw.lock", dryrun=False)
if lock is None:
    sys.exit("не удалось заблокировать UFW")
try:
    ui = UFWFrontend(False)
    if ui.do_action("status-verbose", "", "", False).rstrip("\n") != sys.argv[1]:
        sys.exit("правила UFW изменились")
    cmd = parse_command([sys.argv[0], *sys.argv[2:]])
    if cmd.action != "allow" or cmd.data["iptype"] not in ("v4", "v6") or cmd.force or cmd.dryrun:
        sys.exit("неожиданный формат команды UFW")
    ui.do_action(cmd.action, cmd.data["rule"], cmd.data["iptype"], False)
finally:
    release_lock(lock)' "$@"
}

# После записи разрешена ровно одна новая строка; проверяем и сохранённые
# правила, и активный вход. При чужих изменениях ничего не удаляем.
masterSSHCheckRule() {
  local added
  current=$(LC_ALL=C ufw status verbose) && added=$(LC_ALL=C ufw show added) || return 1
  python3 -I -c 'import sys
status, current, rules, added, peer, port, owner = sys.argv[1:]
def inserted(before, after, row):
    lines = after.splitlines()
    if lines.count(row) != 1:
        return False
    lines.remove(row)
    return lines == before.splitlines()
verbose = "\n".join(" ".join(l.split()) for l in current.splitlines())
original = "\n".join(" ".join(l.split()) for l in status.splitlines())
sys.exit(not (inserted(original, verbose, f"{port}/tcp ALLOW IN {peer} # {owner}") and
              inserted(rules, added, f"ufw allow from {peer} to any port {port} proto tcp comment {owner!r}")))' \
    "$status" "$current" "$rules" "$added" "$peer" "$target" "$owner"
}

SSH_PORT_FILE="$DATA_DIR/ssh_port"
SSH_CONFIG=/etc/ssh/sshd_config
sshd -t -f "$SSH_CONFIG"
SSH_EFFECTIVE=$(sshd -T -f "$SSH_CONFIG")
masterSSH() (
  local cfg=$SSH_CONFIG effective="$SSH_EFFECTIVE" saved='' port target=''
  local -a ports
  mapfile -t ports < <(awk '$1=="port" {print $2}' <<< "$effective" | sort -un)
  ((${#ports[@]})) || exit 1
  if [[ -f $SSH_PORT_FILE ]]; then saved=$(<"$SSH_PORT_FILE"); fi
  for port in "${ports[@]}"; do
    [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || exit 1
    if [[ $port != 22 ]]; then
      if [[ -z $target || $port == "$saved" ]]; then target=$port; fi
    fi
  done
  # sshd -T учитывает Include. Не угадываем порт при расхождении с текущей сессией.
  if [[ -n ${SSH_CONNECTION:-} ]]; then
    [[ " ${ports[*]} " == *" ${SSH_CONNECTION##* } "* ]] || exit 1
  fi
  local unit action keys current status rules peer='' inactive=0
  local -a opened=()
  if systemctl is-active --quiet ssh.socket; then unit=ssh.socket; action=restart
  elif systemctl is-active --quiet sshd.socket; then unit=sshd.socket; action=restart
  elif systemctl is-active --quiet ssh.service; then unit=ssh.service; action=reload
  elif systemctl is-active --quiet sshd.service; then unit=sshd.service; action=reload
  else echo 'ОШИБКА: не найден активный SSH unit' >&2; exit 1; fi
  keys=$(masterSSHKeys "${ports[0]}")
  status=$(LC_ALL=C ufw status verbose)
  rules=$(LC_ALL=C ufw show added)
  [[ $status == 'Status: active'* || $status == 'Status: inactive'* ]] || exit 1
  [[ $rules == 'Added user rules'* ]] || exit 1
  if [[ " ${ports[*]} " == *' 22 '* ]]; then peer=$(masterSSHPeer) || peer=''; fi
  if [[ $status == 'Status: inactive'* ]]; then
    inactive=1
    if [[ " ${ports[*]} " == *' 22 '* && -z $peer ]]; then
      echo 'ОШИБКА: нет проверенного IP сессии для резервного входа на 22. SSH и UFW не изменены.' >&2
      exit 1
    fi
    if ! masterSSHDefaults || ! awk 'NR>1 && NF {exit 1}' <<< "$rules"; then
      echo 'ОШИБКА: нестандартные политики или правила неактивного UFW. Настройте его вручную.' >&2
      exit 1
    fi
  elif [[ -z $target ]] && ! current=$(masterSSHKnownACL 2>&1); then
    echo "⚠️ UFW: ${current:-не удалось проверить доступ}. Оставлен SSH на 22, правила не изменены. Проверьте SSH и веб-порты вручную." >&2
    target=22
  fi
  local migrate=0
  if [[ -z $target ]]; then
    migrate=1
    if masterSSHValidTarget "$saved"; then
      target=$saved
    else
      target=$(genSSHPort)
    fi
    [[ -n $target ]] || { echo 'ОШИБКА: нет свободного SSH-порта' >&2; exit 1; }
    current=$(ss -H -ltn "sport = :$target")
    [[ -z $current ]] || { echo "ОШИБКА: порт $target занят" >&2; exit 1; }
  fi

  local pending='' backup='' candidate='' owner='' changed=0 enabling=0
  # До начала проверено отсутствие совпадающих правил. Повторяем при
  # удалении точную форму allow (включая источник), не удаляем по номеру.
  sshFirewallRule() {
    local -a spec=("$2/tcp")
    if [[ $2 == 22 || ( $inactive == 0 && $2 == "$target" ) ]]; then
      spec=(from "$peer" to any port "$2" proto tcp)
    fi
    if ((!inactive)); then
      if [[ $1 == delete ]]; then
        masterSSHCheckRule && masterSSHActiveWrite "$current" delete allow "${spec[@]}" &&
          current=$(LC_ALL=C ufw status verbose) && [[ $current == "$status" ]] &&
          current=$(LC_ALL=C ufw show added) && [[ $current == "$rules" ]]
      else
        # Даже при ненулевом exit правило могло попасть в UFW.
        owner="XKIT:ssh-${pending##*.}"
        opened+=("$2")
        masterSSHActiveWrite "$status" allow "${spec[@]}" comment "$owner" && masterSSHCheckRule
      fi
    elif [[ $1 == delete ]]; then
      ufw delete allow "${spec[@]}"
    else
      ufw allow "${spec[@]}" comment "XKIT:$1" >/dev/null || return 1
      opened+=("$2")
    fi
  }
  rollbackSSH() {
    local rc=$? idx
    trap - EXIT INT TERM HUP
    set +e
    if ((rc)); then
      echo 'ОШИБКА: настройка SSH не завершена. Не закрывайте текущую сессию.' >&2
      if ((changed)); then
        # Резерв удаляем только после подтверждения старого входа.
        if ! { cp -p "$backup" "$candidate" && mv -fT "$candidate" "$cfg" &&
               systemctl daemon-reload && systemctl "$action" "$unit" &&
               systemctl is-active --quiet "$unit" && [[ $(masterSSHKeys 22) == "$keys" ]]; }; then
          echo "ОШИБКА: старый SSH на 22 после отката не подтверждён. Резерв конфига: $backup" >&2
          backup=''
        fi
      fi
      # enable может вернуть ошибку уже после включения. До подтверждения
      # disable не убираем страховку исходных SSH-портов.
      if ((enabling)) && ufw --force disable >/dev/null &&
          current=$(LC_ALL=C ufw status) && [[ $current == 'Status: inactive' ]]; then
        enabling=0
      fi
      for ((idx=${#opened[@]}-1; idx>=0; idx--)); do
        port=${opened[idx]}
        if ((enabling)) && [[ " ${ports[*]} " == *" $port "* ]]; then
          echo "ОШИБКА: отключение UFW не подтверждено, сохранён вход на $port" >&2
          continue
        fi
        sshFirewallRule delete "$port" || echo "Проверьте правило UFW для $port" >&2
      done
    fi
    rm -f -- "$pending" "$candidate" "$backup"
    exit "$rc"
  }
  trap rollbackSSH EXIT
  trap 'exit 1' INT TERM HUP
  pending=$(mktemp "$DATA_DIR/.ssh_port.XXXXXX")
  if ((migrate)); then
    [[ -f $cfg && ! -L $cfg ]] || exit 1
    backup=$(mktemp "$cfg.orig.XXXXXX")
    candidate=$(mktemp "$cfg.new.XXXXXX")
    cp -p "$cfg" "$backup"
    cp -p "$backup" "$candidate"
    # Явный Port отменяет неявный 22; уже заданный 22 не дублируем.
    { printf 'Port %s\n' "$target"; cat "$backup"; } > "$candidate"
    current=$(sshd -T -f "$candidate")
    if ! grep -qx 'port 22' <<< "$current"; then
      { printf 'Port %s\nPort 22\n' "$target"; cat "$backup"; } > "$candidate"
    fi
    sshd -t -f "$candidate"
    current=$(sshd -T -f "$candidate")
    grep -qx 'port 22' <<< "$current"
    grep -qx "port $target" <<< "$current"
    effective=$current
    cmp -s "$cfg" "$backup"
    changed=1
    mv -fT "$candidate" "$cfg"
    systemctl daemon-reload
    systemctl "$action" "$unit"
  fi
  systemctl is-active --quiet "$unit"
  for port in "${ports[@]}" "$target"; do
    current=$(masterSSHKeys "$port")
    [[ $current == "$keys" ]] || { echo "ОШИБКА: другой ключ SSH на $port" >&2; exit 1; }
  done
  printf '%s\n' "$target" > "$pending"
  chmod 600 "$pending"
  if ((inactive || migrate)); then
    current=$(LC_ALL=C ufw show added)
    [[ $current == "$rules" ]] || { echo 'Правила UFW изменились во время проверки SSH' >&2; exit 1; }
    current=$(LC_ALL=C ufw status verbose)
    [[ $current == "$status" ]] || { echo 'Состояние UFW изменилось во время проверки SSH' >&2; exit 1; }
  fi
  if ((inactive)); then
    for port in "${ports[@]}"; do
      [[ $port != "$target" ]] || continue
      sshFirewallRule ssh-fallback "$port"
    done
  elif ((migrate)); then
    # После reload сессия или профиль могли измениться без изменения правил.
    masterSSHKnownACL || exit 1
  fi
  if ((inactive || migrate)); then
    sshFirewallRule ssh "$target" || { echo "ОШИБКА: не подтверждено правило UFW для SSH на $target" >&2; exit 1; }
  fi
  if ((inactive)); then
    local web
    for web in 80:http 443:https 8443:camo-hy2; do
      port=${web%%:*}
      [[ " ${opened[*]} " != *" $port "* ]] || continue
      if ! grep -Eq "^ufw allow $port/tcp( comment |$)" <<< "$rules"; then
        sshFirewallRule "${web#*:}" "$port"
      fi
    done
    enabling=1
    ufw --force enable >/dev/null
  fi
  current=$(LC_ALL=C ufw status)
  [[ $current == 'Status: active'* ]] || { echo 'ОШИБКА: UFW не активен' >&2; exit 1; }
  mv -fT "$pending" "$SSH_PORT_FILE"
  exit 0
)
masterSSH
SSH_PORT=$(<"$SSH_PORT_FILE")
echo "→ SSH-порт: $SSH_PORT (проверен локально). Проверьте вход извне в отдельной сессии."
SSH_FALLBACK_22=0
# masterSSH проверил все исходные порты после переноса; поздний снимок может отличаться.
if [[ $SSH_PORT != 22 ]] && grep -qx 'port 22' <<< "$SSH_EFFECTIVE"; then
  SSH_FALLBACK_22=1
  echo "  Не закрывайте текущую сессию. С того же IP во втором терминале: ssh -p $SSH_PORT пользователь@${DOMAIN:-адрес_сервера}"
  echo '  Замените пользователя и проверьте вход. Порт 22 оставлен для резерва, автоматически не закрывается.'
fi

# MPTCP disable (runtime + персистент в sysctl.d)
sysctl -w net.mptcp.enabled=0 >/dev/null 2>&1 || true
cat > /etc/sysctl.d/99-xkit-mptcp.conf << 'MPTCPEOF'
net.mptcp.enabled=0
MPTCPEOF

# Fail2ban: bootstrap
if [[ "$F2B_FRESH" == 1 && "$PANEL_VERIFIED" == 1 ]]; then
  # Оба порта до запуска: reload не обязательно перестраивает правило первого бана.
  jail_ports=$SSH_PORT
  if [[ ${SSH_FALLBACK_22:-0} == 1 ]]; then jail_ports+=,22; fi
  if ! "${DEV_PANEL:-$INSTALL_DIR/xkit-panel}" --bootstrap-fail2ban "$jail_ports"; then
    F2B_FAILED=1
    echo "⚠️ Fail2ban: проверьте защиту SSH в Doctor"
  else
    SSH_FALLBACK_22=0
  fi
fi
if [[ ${SSH_FALLBACK_22:-0} == 1 ]]; then
  echo "⚠️ Fail2ban: проверьте оба порта jail sshd ($SSH_PORT и 22)." >&2
fi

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

if [[ -n $DEV_PANEL ]]; then
  if [[ $VERIFY_FAIL != 0 || ${F2B_FAILED:-0} == 1 ]]; then
    echo 'DEV не активирована: проверьте запуск MAIN и защиту SSH. Сохраните текущую SSH-сессию.' >&2
    exit 1
  fi
  echo "→ Сохранение MAIN и переход на $DEV_TAG через Recovery…"
  "$DEV_PANEL" --finish-dev-install "${DEV_MAIN#v}" "${DEV_TAG#v}" || {
    echo 'DEV не подтверждена. Не переустанавливайте поверх данных: проверьте версию и результат обновления через SSH.' >&2
    exit 1
  }
  echo "  ✓ Установлена тестовая версия $DEV_TAG"
fi

echo ""
echo "╔══════════════════════════════════════════════╗"
echo "║         XKIT Panel установлен!               ║"
echo "╚══════════════════════════════════════════════╝"
echo ""
echo "  Панель:  https://$DOMAIN/$SECRET/"
echo "  SSH:     ssh -p $SSH_PORT пользователь@$DOMAIN (проверен локально, вход извне не проверялся)"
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