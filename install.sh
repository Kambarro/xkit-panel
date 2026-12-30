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
DEV_TAG='v2.1.4-dev.6'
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

# До любых изменений, включая установку пакетов и смену реквизитов.
if [[ -e /etc/nginx/conf.d/xkit-panel.conf || -L /etc/nginx/conf.d/xkit-panel.conf ]]; then
  echo 'Уже есть xkit-panel.conf. Для сохранения доступа используйте обновление в панели, не переустановку.' >&2
  exit 1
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
# Certbot и проверка продления используют одно каноническое имя.
DOMAIN=$(printf '%s' "$DOMAIN" | LC_ALL=C tr 'A-Z' 'a-z')
if [[ ! "$DOMAIN" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] &&
   [[ ${#DOMAIN} -gt 246 || ! "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]]; then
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
SSH_ACCESS=''
SSH_STAGE=''
SSH_ABORT=()
# При сбое после переноса выводим только подсказку SSH, без реквизитов панели.
cleanupInstall() {
  trap '' HUP INT TERM
  if ((${#SSH_ABORT[@]})); then
    if ! "${SSH_ABORT[@]}" </dev/null; then
      echo 'ОШИБКА: откат SSH и UFW не подтверждён. Не закрывайте текущую сессию. Проверьте доступ и состояние watchdog через консоль сервера.' >&2 || :
    fi
  fi
  if [[ -n $SSH_ACCESS ]]; then echo "$SSH_ACCESS" >&2 || :; fi
  if [[ -n $SSH_STAGE ]]; then rm -rf -- "$SSH_STAGE"; fi
  rm -rf -- "$TMP"
}
trap cleanupInstall EXIT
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
XKIT_NEW_LINEAGE=0
LE_WEBROOT=/var/www/xkit-acme

# Не идём через чужие ссылки и каталоги, где другой пользователь может подменить файл.
acmeDirectory() {
  local part path='' mode
  local -a parts
  IFS=/ read -ra parts <<< "$1"
  for part in "${parts[@]}"; do
    [[ -n $part ]] || continue
    path+=/$part
    [[ -d $path ]] || mkdir -m 755 -- "$path" || return 1
    [[ ! -L $path && -O $path ]] || return 1
    mode=$(stat -c '%a' "$path") || return 1
    (( (8#$mode & 022) == 0 )) || return 1
  done
}

# -T проверяет и ещё не применённые include. Дамп с секретами остаётся в памяти.
nginxPreflight() {
  /usr/bin/python3 -I - "${1:-acme}" "${2:-}" 2>/dev/null <<'PY'
import hashlib, re, subprocess, sys
from pathlib import Path

action, expected = sys.argv[1:]
test = subprocess.run(['nginx', '-T'], capture_output=True, check=True)
config = test.stdout
if not config.startswith(b'# configuration file ') or b'\0' in config or b'conflicting server name' in test.stderr.lower():
    sys.exit(1)

def section(name, data):
    return b'# configuration file /etc/nginx/conf.d/' + name + b':\n' + data + b'\n'

# Исключаем только точный текст нашего сайта, остальные проверяем на пересечение TCP.
if expected:
    panel = section(b'xkit-panel.conf', Path(expected).read_bytes())
    if config.count(panel) != 1:
        sys.exit(1)
    config = config.replace(panel, b'\n')

# В nginx кавычки и # имеют особый смысл только в начале слова.
token = re.compile(rb'''[ \t\r\n]+|#[^\n]*|[;{}]|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:\\.|\$\{|[^ \t\r\n;{\\])+''', re.S)
pos = servers = 0
words = []
while pos < len(config):
    match = token.match(config, pos)
    raw, pos = match.group(), match.end()
    if raw[:1] in b' \t\r\n#':
        continue
    if raw not in (b';', b'{', b'}'):
        words.append(raw[1:-1] if raw[:1] in (b'"', b"'") else raw)
        continue
    if raw == b'{' and words == [b'server']:
        servers += 1
    if words and words[0] == b'listen' and not {b'udp', b'quic'}.intersection(words[2:]):
        addr = words[1]
        ports = re.fullmatch(rb'([0-9]+)(?:-([0-9]+))?', addr.rsplit(b':', 1)[-1])
        if ports and not addr.startswith(b'unix:'):
            low, high = int(ports[1]), int(ports[2] or ports[1])
            if low <= 8443 <= high or low <= 8081 <= high:
                sys.exit(1)
    words.clear()

# При первом старте допустим только неизменённый default.conf пакета nginx.org.
if action == 'start' and servers:
    default = Path('/etc/nginx/conf.d/default.conf')
    data = default.read_bytes()
    files = subprocess.check_output(['dpkg-query', '-W', '-f=${Conffiles}', 'nginx'])
    entry = [bytes(default), hashlib.md5(data, usedforsecurity=False).hexdigest().encode()]
    if servers != 1 or section(b'default.conf', data) not in config or entry not in [line.split() for line in files.splitlines()]:
        sys.exit(1)
PY
}

acmeState() {
  /usr/bin/python3 -I - "$DOMAIN" "$1" <<'PY'
import os, re, ssl, stat, subprocess, sys
from pathlib import Path
from cryptography import x509

domain, stage = sys.argv[1:]
le = Path('/etc/letsencrypt')
live, archive = le/'live'/domain, le/'archive'/domain
renewal = le/'renewal'/(domain + '.conf')

def check(ok, path):
    if not ok:
        sys.exit(f'ОШИБКА: проверьте сертификат и права: {path}. Файлы не заменены.')

def safe(path, directory=False):
    check(os.path.lexists(path), path)
    s = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    check(kind(s.st_mode) and not s.st_uid and not s.st_mode & 0o022, path)

for p in (le, live.parent, archive.parent, renewal.parent, live, archive):
    if os.path.lexists(p):
        safe(p, True)

def pem(folder, name):
    p = folder/(name + '.pem')
    if p.is_symlink():
        check(p.exists(), p)
        target = p.resolve(strict=True)
        check(target.parent == archive.parent/folder.name and
              re.fullmatch(name + r'[1-9]\d*\.pem', target.name), p)
        safe(target.parent, True)
        safe(target)
    else:
        safe(p)
    return p

def names(p):
    leaf = x509.load_pem_x509_certificate(p.read_bytes())
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return [s.lower() for s in san.get_values_for_type(x509.DNSName)]

if not any(os.path.lexists(p) for p in (live, archive, renewal)):
    check(stage != 'issued', live)
    # --cert-name не ищет совпадения SAN у сертификатов с другими именами.
    for folder in live.parent.glob('*'):
        if folder.name == 'README':
            continue
        safe(folder, True)
        existing = names(pem(folder, 'fullchain'))
        if domain.lower() in existing or '*.' + domain.partition('.')[2].lower() in existing:
            sys.exit(f'ОШИБКА: для {domain} уже есть другой сертификат: {folder}. Дубликат не запрошен.')
    print('new')
    sys.exit()

cert, key = pem(live, 'fullchain'), pem(live, 'privkey')
dns_names = names(cert)
check(dns_names, cert)
try:
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key, password=b'')
except (OSError, ValueError):
    sys.exit(f'ОШИБКА: сертификат и ключ не составляют пару: {live}')
check(subprocess.run(['openssl', 'verify', '-purpose', 'sslserver', '-verify_hostname', domain,
                      '-untrusted', cert, cert], stdout=subprocess.DEVNULL).returncode == 0, cert)
if stage == 'issued':
    from configobj import ConfigObj
    check(dns_names == [domain.lower()], cert)
    safe(renewal)
    cfg = ConfigObj(str(renewal), interpolation=False)
    check(cfg.get('archive_dir') == str(archive), renewal)
    params = cfg.get('renewalparams', {})
    check(params.get('authenticator') == 'webroot' and
          params.get('webroot_map', {}).get(domain) == '/var/www/xkit-acme', renewal)
    for name in ('cert', 'chain', 'fullchain', 'privkey'):
        p = live/(name + '.pem')
        target = archive/(name + '1.pem')
        safe(target)
        check(cfg.get(name) == str(p) and p.is_symlink() and p.resolve(strict=True) == target, p)
    check(cert.read_bytes() == (live/'cert.pem').read_bytes() + (live/'chain.pem').read_bytes(), cert)
print('reuse')
PY
}

acmeDNS() {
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
}

# Изолированный EXIT: не заменяет очистку установщика и не трогает чужой nginx.
acmeIssue() (
  local conf=/etc/nginx/conf.d/xkit-acme.conf stage='' probe='' pid='' reload=0
  local listeners lock
  local challenge=$LE_WEBROOT/.well-known/acme-challenge ipv6='' active=1
  acmeCleanup() {
    local rc=$1
    trap - EXIT
    trap '' HUP INT TERM
    if [[ -n $probe ]]; then rm -f -- "$probe" || rc=1; fi
    if [[ -n $pid ]]; then
      kill -TERM "$pid" 2>/dev/null || rc=1
      wait "$pid" || rc=1
    fi
    if [[ -n $stage ]]; then
      if [[ ! -L $conf && $stage -ef $conf ]] && cmp -s "$conf" "$TMP/acme.vhost"; then
        rm -f -- "$conf" || rc=1
      elif (( reload )); then
        echo "ОШИБКА: $conf изменён параллельно; проверьте nginx." >&2
        rc=1
        reload=0
      fi
      rm -f -- "$stage" || rc=1
    fi
    if (( reload )); then
      nginxPreflight && systemctl reload nginx || {
        echo 'ОШИБКА: после удаления временного сайта проверьте nginx -t и reload.' >&2; exit 1; }
    fi
    exit "$rc"
  }
  trap 'acmeCleanup $?' EXIT
  trap 'exit 1' HUP INT TERM

  acmeProbe() {
    local addr code
    local -a addresses=(127.0.0.1)
    if [[ -n $ipv6 ]]; then addresses+=('[::1]'); fi
    for addr in "${addresses[@]}"; do
      code=$(curl -q --noproxy '*' -s --max-time 2 --max-filesize 128 -o "$TMP/acme.response" \
        -w '%{http_code}' -H "Host: $DOMAIN" "http://$addr/.well-known/acme-challenge/${probe##*/}") || return 1
      [[ $code == 200 ]] && cmp -s "$probe" "$TMP/acme.response" || return 1
    done
  }

  exec {lock}<"$LE_WEBROOT" || exit 1
  flock -n "$lock" || { echo 'Проверка сертификата уже выполняется.' >&2; exit 1; }
  if [[ -n ${DNS_AAAA// /} ]]; then ipv6='listen [::]:80;'; fi
  systemctl is-active --quiet nginx || {
    [[ $? == 3 ]] || exit 1
    active=0
    listeners=$(ss -H -ltn 'sport = :80') || exit 1
    [[ -z $listeners ]] || { echo 'ОШИБКА: порт 80 занят вне nginx.service.' >&2; exit 1; }
  }
  probe=$(mktemp "$challenge/xkit-XXXXXXXXXXXXXXXX") || exit 1
  openssl rand -hex 32 >"$probe" && chmod 644 "$probe" || exit 1
  if (( !active )) || ! acmeProbe; then
    cat >"$TMP/acme.vhost" <<NEOF || exit 1
server {
    listen 80;
    $ipv6
    server_name $DOMAIN;
    location ^~ /.well-known/acme-challenge/ { root $LE_WEBROOT; default_type text/plain; }
    location / { return 404; }
}
NEOF
    if (( active )); then
      acmeDirectory /etc/nginx/conf.d || exit 1
      stage=$(mktemp /etc/nginx/.xkit-acme-XXXXXXXX) || exit 1
      cp "$TMP/acme.vhost" "$stage" && ln -T "$stage" "$conf" || exit 1
      if ! nginxPreflight; then
        echo 'ОШИБКА: проверьте nginx -t, имена сайтов и listen на 8443/8081.' >&2; exit 1
      fi
      reload=1
      systemctl reload nginx || exit 1
    else
      # Не запускаем все чужие сайты для одной проверки. Завершаем только своего ребёнка.
      printf 'pid "%s/acme.pid"; events {} http { include "%s/acme.vhost"; }\n' "$TMP" "$TMP" >"$TMP/acme.conf" || exit 1
      nginx -t -q -c "$TMP/acme.conf" || exit 1
      nginx -c "$TMP/acme.conf" -g 'daemon off;' &
      pid=$!
    fi
    # После reload старые воркеры ещё могут принимать соединения.
    local hits=0
    for _ in {1..20}; do
      if acmeProbe; then hits=$((hits+1)); else hits=0; fi
      if (( hits == 3 )); then break; fi
      sleep .1
    done
    (( hits == 3 )) || { echo 'ОШИБКА: nginx не вернул точное содержимое ACME-проверки.' >&2; exit 1; }
  fi
  [[ $(acmeState inspect) == new ]] || exit 1
  # Явная карта сохраняется и при переиспользовании авторизации у CA.
  certbot certonly -q --webroot -w "$LE_WEBROOT" --cert-name "$DOMAIN" -d "$DOMAIN" \
    --webroot-map "{\"$DOMAIN\":\"$LE_WEBROOT\"}" \
    --keep-until-expiring --non-interactive --agree-tos --no-directory-hooks -m "admin@$DOMAIN" </dev/null || exit 1
  acmeState issued >/dev/null || exit 1
)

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
  acmeDirectory "$LE_WEBROOT/.well-known/acme-challenge" || {
    echo "ОШИБКА: небезопасный путь к каталогу проверки $LE_WEBROOT" >&2; exit 1; }
  LE_STATE=$(acmeState inspect) || exit 1
  if [[ $LE_STATE == reuse ]]; then
    echo "  ✓ Сертификат для $DOMAIN уже выпущен и действителен — выпуск пропущен"
    if ! openssl x509 -checkend 2592000 -noout -in "$CERT_DIR/fullchain.pem" >/dev/null; then
      echo "  ⚠️  До истечения сертификата менее 30 дней. Проверьте продление."
    fi
  else
    acmeDNS
    if ! acmeIssue; then
      echo "ОШИБКА: не удалось подтвердить выпуск сертификата для $DOMAIN."
      echo "  Проверьте конфигурацию nginx, доступность TCP 80 и журнал /var/log/letsencrypt/letsencrypt.log."
      exit 1
    fi
    XKIT_NEW_LINEAGE=1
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
renderPanelVhost() {
  # 8443/TCP — только локальная цель REALITY. Внешний HTTPS идёт через 443.
  # 8443/UDP принадлежит самому транспорту и настраивается независимо.
  local ipv6=''
  if [[ $1 == 1 ]]; then ipv6=$'\n    listen [::]:80;'; fi
  cat << XEOF
server {
    listen 127.0.0.1:8443 ssl;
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
    listen 80;${ipv6}
    server_name $DOMAIN;
    root $CAMO_DIR;
    # ACME challenge для renew (certbot --webroot): должен отдаваться до try_files
    location /.well-known/acme-challenge/ { root /var/www/xkit-acme; default_type text/plain; }
    location / { try_files \$uri \$uri/ /index.html; }
}
# plaintext fallback для xray TLS-dispatcher (TLS уже снят, :8443 ssl не примет)
server {
    listen 127.0.0.1:8081 bind;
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
}

# Только loopback. Сверяем и доверие, и точный leaf: у другого сайта может
# быть действующий сертификат на то же имя. Секретный путь не нужен.
panelWebProbe() {
  /usr/bin/python3 -I - "$DOMAIN" "$CERT_DIR/fullchain.pem" "$CAMO_DIR/index.html" "$@" <<'PY'
import http.client, json, signal, ssl, subprocess, sys, time
from pathlib import Path

domain, cert, index, *ports = sys.argv[1:]
stable = ports[0] == '--stable'

def probe():
    global stage
    if stable:
        for unit in ('xray', 'xkit-panel', 'nginx'):
            stage = f'{unit}: is-active'
            if subprocess.run(['systemctl', 'is-active', '--quiet', unit], timeout=2,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
                return False
    stage = '8443: тело сайта (index.html)'
    if stable and not Path(index).is_file():
        return False
    site = Path(index).read_bytes()
    if not site:
        return False
    stage = '8443: сертификат на диске'
    leaf = ssl.PEM_cert_to_DER_cert(Path(cert).read_text().split('-----END CERTIFICATE-----', 1)[0] + '-----END CERTIFICATE-----')
    if cert == '/etc/xkit-panel/tls/fullchain.pem':
        ctx = ssl.create_default_context(cafile=cert)
        ctx.check_hostname = False  # IP: локальный self-signed без SAN, закреплён точный сертификат
    else:
        ctx = ssl.create_default_context()
    for port in ports:
        addr, port = ('::1', 80) if port == 'v6' else ('127.0.0.1', int(port))
        stage = f'{port}: connect'
        conn = http.client.HTTPConnection(addr, port, timeout=2)
        try:
            conn.connect()
            if port in (443, 8443):
                stage = f'{port}: TLS'
                try:
                    conn.sock = ctx.wrap_socket(conn.sock, server_hostname=domain)
                except ssl.SSLCertVerificationError:
                    stage = f'{port}: сертификат (имя или цепочка)'
                    return False
                stage = f'{port}: сертификат не совпадает с установленным'
                if conn.sock.getpeercert(binary_form=True) != leaf:
                    return False
            if port == 8080:
                stage = '8080: health'
                conn.request('GET', '/api/health')
                resp = conn.getresponse()
                body = resp.read(65537)
                if resp.status != 200 or len(body) > 65536 or json.loads(body).get('panel') != 'ok':
                    return False
            else:
                stage = f'{port}: статус или тело сайта'
                conn.request('GET', '/', headers={'Host': domain})
                resp = conn.getresponse()
                if resp.status != 200 or resp.read(len(site) + 1) != site:
                    return False
        finally:
            conn.close()
    return True

# При первом запуске панель может перезапустить Xray. Один предел на всю
# серию, в том числе при медленном чтении по байту. Для публикации — одна проба.
stage = 'нет трёх успешных проверок подряд'
if stable:
    signal.signal(signal.SIGALRM, lambda *_: sys.exit(f'  ✗ Не подтверждена готовность: {stage}.'))
    signal.alarm(int(ports[1]))
    ports = ports[2:]
hits = 0
while True:
    try:
        ok = probe()
    except (OSError, ValueError, AttributeError, RecursionError, http.client.HTTPException, subprocess.TimeoutExpired):
        ok = False
    if not stable:
        sys.exit(0 if ok else 1)
    if ok:
        hits += 1
        if hits == 3:
            break
        stage = 'нет трёх успешных проверок подряд'
    else:
        hits = 0
    time.sleep(1)
PY
}

# === SSH HARDENING (мастер) ===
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

  masterSSHDefaults || { echo 'нестандартная политика или выключен IPv6' >&2; return 1; }
  local line name info app='^[0-9,:]+(/(tcp|udp))?[[:space:]]+\(([a-zA-Z0-9][a-zA-Z0-9._+ -]{0,63})( \(v6\))?\)[[:space:]]+ALLOW[[:space:]]+IN '
  local -a reports=()
  local -A seen=()
  while IFS= read -r line; do
    [[ $line =~ $app ]] || continue
    name=${BASH_REMATCH[3]}
    [[ $name != v6 && $name != all && ! ${seen[$name]+found} ]] || continue
    info=$(LC_ALL=C ufw app info "$name" 2>&1) || { echo "профиль $name недоступен" >&2; return 1; }
    reports+=("$name" "$info")
    seen[$name]=1
  done <<< "$status"
  python3 -I - "$target" "$status" "$rules" "${reports[@]}" <<'PY'
import ipaddress, json, re, sys
target = int(sys.argv[1])
status, rules = sys.argv[2:4]
profiles = dict(zip(sys.argv[4::2], sys.argv[5::2]))
apps = {}
for name, info in profiles.items():
    parts = re.split(r"\nPorts?:\n", info)
    if len(parts) != 2 or not info.startswith(f"Profile: {name}\n") or info.count("Profile:") != 1:
        sys.exit(f"неоднозначный профиль {name}")
    apps[name] = [row.strip() for row in parts[1].splitlines()]
    if not apps[name] or name == "OpenSSH" and apps[name] != ["22/tcp"]:
        sys.exit(f"неверный набор портов профиля {name}")

actual, expected, ssh, spans = [], [], [], []
defaults = 0
for line in status.splitlines()[1:]:
    columns, sep, comment = line.partition(" # ")
    text = " ".join(columns.split()) + sep + comment
    if text in ("", "To Action From", "-- ------ ----", "New profiles: skip") or text.startswith("Logging:"):
        continue
    if text.startswith("New profiles:"):
        sys.exit("нестандартная политика новых профилей UFW")
    if re.fullmatch(r"Default: deny \(incoming\), allow \(outgoing\)(, (disabled|deny) \(routed\))?", text):
        defaults += 1
        continue
    if " ALLOW IN " not in text:
        sys.exit("нестандартная политика или правило вместо ALLOW IN")
    actual.append(text)
if defaults != 1:
    sys.exit("не подтверждена политика deny incoming, allow outgoing")

def check_ports(group, name, net):
    ports, _, proto = group.partition("/")
    if not re.fullmatch(r"[0-9]+|[0-9,:]+/(?:tcp|udp)", group):
        sys.exit(f"неизвестные порты или протокол: {name}")
    for span in ports.split(","):
        if not re.fullmatch(r"[1-9][0-9]{0,4}(?::[1-9][0-9]{0,4})?", span):
            sys.exit(f"неверный порт: {name}")
        lo, _, hi = span.partition(":")
        lo, hi = int(lo), int(hi or lo)
        if not lo <= hi <= 65535:
            sys.exit(f"неверный диапазон портов: {name}")
        if proto != "udp" and lo <= target <= hi:
            sys.exit(f"{name} пересекает новый SSH-порт {target}")
        if proto != "udp" and lo <= 22 <= hi:
            if name not in ("22/tcp", "OpenSSH"):
                sys.exit(f"{name} пересекает SSH на 22")
            ssh.append(net)
        for a, b, transport, network in spans:
            if (a <= hi and lo <= b and (not proto or not transport or proto == transport)
                    and net.version == network.version and net.overlaps(network)):
                sys.exit(f"пересекаются разрешения UFW: {name}")
        spans.append((lo, hi, proto, net))

# Восстанавливаем каждую строку status verbose из show added и app info,
# включая обе семьи публичного правила и каждую группу портов профиля.
for row in rules.splitlines()[1:]:
    match = re.fullmatch(r"ufw allow (.+?)(?: comment '([^']+)')?", row)
    if not match:
        sys.exit("ожидалось простое входящее разрешение в ufw show added")
    spec, comment = match.groups()
    scoped = re.fullmatch(r"from (\S+) to any (port|app) (.+)", spec)
    if scoped:
        src, kind, spec = scoped.groups()
        try:
            sources = [(src, ipaddress.ip_network(src))]
        except ValueError:
            sys.exit("нестандартный источник UFW")
        if kind == "port":
            spec = spec.replace(" proto ", "/")
    else:
        sources = [("Anywhere", ipaddress.ip_network("0.0.0.0/0")), ("Anywhere (v6)", ipaddress.ip_network("::/0"))]
    name = spec[1:-1] if spec.startswith("'") and spec.endswith("'") else spec
    simple = bool(re.fullmatch(r"[1-9][0-9]{0,4}(?:/(?:tcp|udp))?", spec))
    if (not simple and name not in apps) or (scoped and (kind == "port") != simple):
        sys.exit("неизвестный профиль, порт или ограничение в ufw show added")
    for src, net in sources:
        for group in [spec] if simple else apps[name]:
            check_ports(group, name, net)
            if simple:
                dst = group + (" (v6)" if src == "Anywhere (v6)" else "")
            else:
                suffix = " (v6)" if net.version == 6 else ""
                dst = f"{group} ({name}{suffix})"
            expected.append(f"{dst} ALLOW IN {src}" + (f" # {comment}" if comment else ""))
if sorted(actual) != sorted(expected):
    sys.exit("не совпадают status verbose и show added" + (": " + ", ".join(apps) if apps else ""))
if sorted((net.version, net.prefixlen) for net in ssh) != [(4, 0), (6, 0)]:
    sys.exit("доступ на 22 ограничен: открывать новый порт всем нельзя")
print(json.dumps(profiles, sort_keys=True))
PY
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

# Неизвестная подкоманда старой MAIN может запустить сервер вместо проверки.
masterSSHMain() {
  "$INSTALL_DIR/xkit-panel" --build-info </dev/null | python3 -I -c 'import json, re, sys
b = json.load(sys.stdin)
v = b.get("version", "")
if (b.get("channel") != "main" or b.get("dirty") is not False or b.get("protocol") != 1 or
    not re.fullmatch("[0-9a-f]{40}", b.get("commit", "")) or
    not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", v)):
    sys.exit(1)
if tuple(map(int, v.split("."))) >= (2, 1, 4):
    print("supported")
elif v == "2.1.3":
    print("single")'
}

SSH_PORT_FILE="$DATA_DIR/ssh_port"
SSH_CONFIG=/etc/ssh/sshd_config
sshd -t -f "$SSH_CONFIG"
SSH_EFFECTIVE=$(sshd -T -f "$SSH_CONFIG")
masterSSH() {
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
  local unit keys current status rules profiles peer='' inactive=0
  local panel=${DEV_PANEL:-} pending backup candidate owner interrupted=0
  if systemctl is-active --quiet ssh.socket; then unit=ssh.socket
  elif systemctl is-active --quiet sshd.socket; then unit=sshd.socket
  elif systemctl is-active --quiet ssh.service; then unit=ssh.service
  elif systemctl is-active --quiet sshd.service; then unit=sshd.service
  else echo 'ОШИБКА: не найден активный SSH unit' >&2; exit 1; fi
  keys=$(masterSSHKeys "${ports[0]}")
  if [[ " ${ports[*]} " == *' 8443 '* ]]; then
    echo 'ОШИБКА: SSH использует локальный порт сайта 8443. SSH и UFW не изменены.' >&2
    exit 1
  fi
  if [[ $F2B_FRESH == 1 && -z $panel ]]; then
    local support=''
    if [[ $PANEL_VERIFIED == 1 ]]; then support=$(masterSSHMain) || support=''; fi
    case $support in
      supported) panel=$INSTALL_DIR/xkit-panel ;;
      single) if ((${#ports[@]} > 1)); then SSH_SKIP_BOOTSTRAP=1; fi ;;
      *) SSH_SKIP_BOOTSTRAP=1 ;;
    esac
    if [[ -z $panel ]]; then
      echo '⚠️ MAIN: нет подтверждённой поддержки безопасного переноса SSH. SSH и UFW не изменены. Проверьте доступ и Fail2ban вручную.' >&2
    fi
  fi
  if [[ -z $target && $F2B_FRESH == 1 && -n $panel ]]; then
    [[ $PANEL_VERIFIED == 1 ]] || exit 1
    if ! peer=$(masterSSHPeer) || ! masterSSHSession; then
      echo 'ОШИБКА: не подтверждена текущая SSH-сессия на 22. SSH и UFW не изменены.' >&2
      exit 1
    fi
    if ! command -v ufw >/dev/null 2>&1; then
      echo "→ UFW не найден, устанавливаем…"
      apt-get -o DPkg::Lock::Timeout=300 install -y -qq ufw >/dev/null 2>&1 || {
        echo "ОШИБКА: не удалось установить ufw"; exit 1; }
    fi
    status=$(LC_ALL=C ufw status verbose)
    rules=$(LC_ALL=C ufw show added)
    [[ ${status%%$'\n'*} == 'Status: active' || $status == 'Status: inactive' ]] || {
      echo 'ОШИБКА: состояние UFW неизвестно. SSH и UFW не изменены.' >&2; exit 1; }
    [[ $rules == 'Added user rules'* ]] || { echo 'ОШИБКА: неизвестный формат ufw show added' >&2; exit 1; }
    if [[ $status == 'Status: inactive' ]]; then inactive=1; fi
    if masterSSHValidTarget "$saved"; then
      target=$saved
    else
      target=$(genSSHPort)
    fi
    [[ -n $target ]] || { echo 'ОШИБКА: нет свободного SSH-порта' >&2; exit 1; }
    current=$(ss -H -ltn "sport = :$target")
    [[ -z $current ]] || { echo "ОШИБКА: порт $target занят" >&2; exit 1; }
    "$panel" ssh-preflight "$target" "$peer" </dev/null
    if ((inactive)); then
      masterSSHDefaults && awk 'NR==2 && $0=="(None)" {next} NR>1 && NF {exit 1}' <<< "$rules" || {
        echo 'ОШИБКА: нестандартная политика или правила неактивного UFW.' >&2; exit 1; }
    else
      profiles=$(masterSSHKnownACL)
    fi
  else
    target=${target:-22}
    for port in "${ports[@]}"; do
      current=$(masterSSHKeys "$port")
      [[ $current == "$keys" ]] || { echo "ОШИБКА: другой ключ SSH на $port" >&2; exit 1; }
    done
    if [[ $saved != "$target" ]]; then
      pending=$(mktemp "$DATA_DIR/.ssh_port.XXXXXX")
      printf '%s\n' "$target" > "$pending"
      chmod 600 "$pending"
      mv -fT "$pending" "$SSH_PORT_FILE"
    fi
    SSH_PORT=$target
    SSH_ACCESS="  SSH-порт: $target (без изменений)
  Порт проверен локально, вход извне не проверялся.
  Не закрывайте текущую сессию. Во втором терминале замените имя пользователя и проверьте вход:
    ssh -p $target -o ControlPath=none пользователь@${DOMAIN:-адрес_сервера}"
    if ! status=$(LC_ALL=C ufw status 2>/dev/null) || [[ ${status%%$'\n'*} != 'Status: active' ]]; then
      SSH_ACCESS+=$'\n  Внимание: активный UFW не подтверждён. Проверьте сетевой экран и настройте его вручную.'
    fi
    return 0
  fi

  # Перед заменой конфига и после reload: профиль и сессия могут измениться независимо от правил.
  recheckSSHFirewall() {
    current=$(LC_ALL=C ufw show added)
    [[ $current == "$rules" ]] || { echo 'Правила UFW изменились во время проверки SSH' >&2; exit 1; }
    current=$(LC_ALL=C ufw status verbose)
    [[ $current == "$status" ]] || { echo 'Состояние UFW изменилось во время проверки SSH' >&2; exit 1; }
    masterSSHSession || { echo 'Не подтверждена текущая SSH-сессия' >&2; exit 1; }
    if ((inactive)); then
      masterSSHDefaults || { echo 'Политика неактивного UFW изменилась' >&2; exit 1; }
    else
      current=$(masterSSHKnownACL) || exit 1
      [[ $current == "$profiles" ]] || { echo 'Профили UFW изменились во время проверки SSH' >&2; exit 1; }
    fi
  }
  [[ -f $cfg && ! -L $cfg ]] || exit 1
  SSH_STAGE=$(mktemp -d "$cfg.xkit.XXXXXX")
  backup=$SSH_STAGE/original
  candidate=$SSH_STAGE/candidate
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
  recheckSSHFirewall
  cmp -s "$cfg" "$backup"
  # Не прерываем промежуток между успешным arm и регистрацией аварийного выхода.
  trap 'interrupted=1' HUP INT TERM
  owner=$("$panel" ssh-arm "$target" "$peer" "$backup" "$candidate" "$unit" </dev/null) || interrupted=1
  # Без квитанции только watchdog вправе откатывать операцию.
  [[ $owner =~ ^[0-9a-f]{24}$ ]] || exit 1
  SSH_ABORT=("$panel" ssh-abort "$target" "$peer" "$owner")
  trap 'exit 1' HUP INT TERM
  ((interrupted == 0)) || exit 1
  # Без активного UFW новый порт доступен уже при запуске слушателя.
  if ! "$panel" ssh-bootstrap "$target" "$peer" "$owner" </dev/null; then
    echo 'ОШИБКА: Fail2ban не подтвердил защиту обоих SSH-портов. Не закрывайте текущую сессию.' >&2
    exit 1
  fi
  recheckSSHFirewall
  current=$(ss -H -ltn "sport = :$target")
  [[ -z $current ]] || { echo "ОШИБКА: порт $target занят" >&2; exit 1; }
  current=$(sshd -T -f "$candidate")
  [[ $current == "$effective" && ! -L $cfg ]] && cmp -s "$cfg" "$backup" || {
    echo 'ОШИБКА: конфигурация SSH изменилась во время установки.' >&2; exit 1; }
  "$panel" ssh-listen "$target" "$peer" "$owner" "$candidate" </dev/null
  for port in "${ports[@]}" "$target"; do
    current=$(masterSSHKeys "$port")
    [[ $current == "$keys" ]] || { echo "ОШИБКА: другой ключ SSH на $port" >&2; exit 1; }
  done
  recheckSSHFirewall
  # wait прерывается по HUP, даже пока панель ждёт вторую сессию.
  "$panel" ssh-activate "$target" "$peer" "$owner" </dev/null &
  wait "$!"
  [[ -f $SSH_PORT_FILE && ! -L $SSH_PORT_FILE && $(stat -c %a "$SSH_PORT_FILE") == 600 &&
     $(<"$SSH_PORT_FILE") == "$target" ]] || {
    echo 'ОШИБКА: не подтверждена запись SSH-порта. Не закрывайте текущую сессию.' >&2; exit 1; }
  SSH_ABORT=()
  trap - HUP INT TERM
  SSH_PORT=$target
  SSH_BOOTSTRAPPED=1
  SSH_ACCESS="  Новый SSH-порт: $target. Вход во второй сессии подтверждён.
  UFW: основной порт открыт для IPv4 и IPv6. Резервный порт 22 — только с IP $peer.
  Fail2ban: настройка обоих SSH-портов проверена. До первого бана правило может ожидать создания.
    ssh -p $target -o ControlPath=none пользователь@${DOMAIN:-адрес_сервера}"
}
SSH_BOOTSTRAPPED=0
SSH_SKIP_BOOTSTRAP=0
masterSSH
SSH_FALLBACK_22=0
if [[ $SSH_BOOTSTRAPPED == 0 && $SSH_PORT != 22 ]] && grep -qx 'port 22' <<< "$SSH_EFFECTIVE"; then
  SSH_FALLBACK_22=1
  SSH_ACCESS+=$'\n  Порт 22 оставлен для резерва, автоматически не закрывается.'
fi

# MPTCP disable (runtime + персистент в sysctl.d)
sysctl -w net.mptcp.enabled=0 >/dev/null 2>&1 || true
cat > /etc/sysctl.d/99-xkit-mptcp.conf << 'MPTCPEOF'
net.mptcp.enabled=0
MPTCPEOF

# Fail2ban: bootstrap
if [[ "$F2B_FRESH" == 1 && "$PANEL_VERIFIED" == 1 && ${SSH_BOOTSTRAPPED:-0} == 0 && ${SSH_SKIP_BOOTSTRAP:-0} == 0 ]]; then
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
# После webroot nginx может уже обслуживать другие сайты. Не убиваем
# чужой процесс при занятом порте и не удаляем его PID-файл.
systemctl daemon-reload
publishPanelVhost() (
  local conf=/etc/nginx/conf.d/xkit-panel.conf stage='' expected=$TMP/panel.vhost
  local action=reload attempted=0 ipv6=0 hits=0 listeners lock started='' rc=0
  local webPorts='( sport = :8443 or sport = :8081 )'
  local -a ports=(8443 8081 80)
  acmeDirectory /etc/nginx/conf.d || exit 1
  exec {lock}</etc/nginx/conf.d || exit 1
  flock -n "$lock" || exit 1
  listeners=$(ss -Hlnt "$webPorts") || exit 1
  [[ -z $listeners ]] || { echo 'ОШИБКА: TCP 8443 или 8081 уже занят. Проверьте владельца порта.' >&2; exit 1; }
  systemctl is-active --quiet nginx || { [[ $? == 3 ]] || exit 1; action=start; }
  # При повторном использовании сертификата проверка DNS могла не запускаться.
  if [[ -n ${DNS_AAAA:-} || -n $(ip -6 -o addr show scope global) ]]; then
    ipv6=1
    ports+=(v6)
  fi
  renderPanelVhost "$ipv6" >"$expected" || exit 1
  panelVhostOwned() {
    [[ ! -L $conf && $conf -ef $stage ]] && cmp -s "$expected" "$conf"
  }
  panelUnit() {
    systemctl show --all -p ActiveState -p MainPID -p InvocationID -p Job nginx
  }
  panelSockets() {
    local sockets
    sockets=$(ss -Hlnpt "$webPorts") || return 1
    # И TLS для REALITY, и открытый HTTP для диспетчера — только на loopback.
    # При откате проверяем владельца обоих портов даже при ошибочном wildcard.
    awk -v pid="${1:-}" '
      pid && !index($0,"pid=" pid ",") {next}
      !pid && $4 != "127.0.0.1:8443" && $4 != "127.0.0.1:8081" {bad=1}
      $4 ~ /:8443$/ {tls++}
      $4 ~ /:8081$/ {plain++}
      END {exit (bad || !tls || !plain || (!pid && NR != 2))}' <<<"$sockets"
  }
  panelVhostRollback() {
    # Даже при ненулевом коде start/reload сайт мог уже примениться.
    local unit pid
    if [[ $action == reload ]]; then
      # On a concurrent configuration change never reload the conflicting
      # file. The rejected nginx cycle can hold partial binds during retries.
      if nginxPreflight; then
        systemctl reload nginx || return 1
      else
        echo 'Конфигурация nginx изменилась. Проверьте её перед следующим reload.' >&2
      fi
    else
      unit=$(panelUnit) || return 1
      if ! grep -Fxq 'ActiveState=inactive' <<<"$unit"; then
        [[ -n $started && $unit == "$started" ]] && grep -Fxq 'Job=' <<<"$unit" || return 1
        grep -Fxq 'ActiveState=active' <<<"$unit" && grep -Eq '^InvocationID=[[:xdigit:]]{32}$' <<<"$unit" || return 1
        pid=$(awk -F= '$1=="MainPID" {print $2}' <<<"$unit")
        [[ $pid =~ ^[1-9][0-9]*$ && /proc/$pid/exe -ef $(command -v nginx) ]] && panelSockets "$pid" || return 1
        [[ $(panelUnit) == "$started" ]] && systemctl stop nginx || return 1
        unit=$(panelUnit) && grep -Fxq 'ActiveState=inactive' <<<"$unit" || return 1
      fi
    fi
    for _ in {1..50}; do
      listeners=$(ss -Hlnt "$webPorts") || return 1
      [[ -z $listeners ]] && return 0
      sleep .1
    done
    return 1
  }
  cleanupPanelVhost() {
    local rc=$?
    trap - EXIT
    trap '' HUP INT TERM
    if (( rc != 0 )) && [[ -n $stage && ( $conf -ef $stage || $attempted == 1 ) ]]; then
      if ! panelVhostOwned || ! rm -- "$conf"; then
        echo 'ОШИБКА: файл сайта изменён или не удалён, проверьте nginx вручную.' >&2
      elif (( attempted )) && ! panelVhostRollback; then
        echo 'ОШИБКА: проверьте откат nginx вручную (состояние службы и порты).' >&2
      fi
    fi
    if [[ -n $stage ]]; then rm -f -- "$stage" || exit 1; fi
    exit "$rc"
  }
  trap cleanupPanelVhost EXIT
  trap 'exit 1' HUP INT TERM
  stage=$(mktemp /etc/nginx/conf.d/.xkit-panel-XXXXXXXX) || exit 1
  cp "$expected" "$stage" && ln -T "$stage" "$conf" || {
    echo 'ОШИБКА: не удалось создать xkit-panel.conf без замены. Используйте обновление в панели.' >&2; exit 1; }
  if ! nginxPreflight "$action" "$expected"; then
    echo 'ОШИБКА: проверьте nginx -t, имена сайтов и listen на 8443/8081. Остановленный nginx с другими сайтами не запускаем.' >&2; exit 1
  fi
  panelVhostOwned || exit 1
  if [[ $action == start ]]; then
    listeners=$(ss -Hlnt 'sport = :80') && [[ -z $listeners ]] || exit 1
    local before
    before=$(panelUnit) && grep -Fxq 'ActiveState=inactive' <<<"$before" &&
      grep -Fxq 'MainPID=0' <<<"$before" && grep -Fxq 'Job=' <<<"$before" || exit 1
  fi
  # A terminal disconnect can arrive after the unit starts but before
  # systemctl returns. Defer cancellation until we can identify our unit.
  local interrupted=0
  trap 'interrupted=1' HUP INT TERM
  attempted=1
  if [[ $action == start ]]; then
    # Keep waiting for the start job even if the SSH process group gets HUP.
    (trap '' HUP INT TERM; systemctl start nginx) || rc=$?
    started=$(trap '' HUP INT TERM; panelUnit) || exit 1
  else
    systemctl reload nginx || rc=$?
  fi
  trap 'exit 1' HUP INT TERM
  (( interrupted == 0 )) || exit 1
  (( rc == 0 )) || exit 1
  for _ in {1..15}; do
    if panelWebProbe "${ports[@]}"; then hits=$((hits+1)); else hits=0; fi
    if (( hits == 3 )); then
      panelVhostOwned && panelSockets && nginxPreflight "$action" "$expected" || exit 1
      exit 0
    fi
    sleep .1
  done
  exit 1
)
publishPanelVhost || { echo 'ОШИБКА: не подтверждено применение сайта nginx. Проверьте порты, сертификат и журнал nginx.' >&2; exit 1; }

# TLS renewal: verified panel
TLS_RENEWAL_FAILED=0
if [[ $CERT_DIR == "/etc/letsencrypt/live/$DOMAIN" && $PANEL_VERIFIED == 1 ]]; then
  tls_panel=${DEV_PANEL:-$INSTALL_DIR/xkit-panel}
  # Без --dev установщик берёт Latest. У предыдущей MAIN этих команд нет.
  if ! tls_help=$("$tls_panel" --help 2>/dev/null) ||
     [[ $tls_help != *'xkit-panel --check-tls-renewal'* || $tls_help != *'xkit-panel --repair-tls-renewal --confirm'* ]]; then
    echo '⚠️ Эта версия панели не поддерживает проверку автопродления TLS. Проверьте Certbot и применение сертификата в nginx вручную.' >&2
    if [[ -n $DEV_PANEL ]]; then TLS_RENEWAL_FAILED=1; fi
  elif [[ ${XKIT_NEW_LINEAGE:-0} == 1 ]]; then
    # Только для сертификата, который был создан в текущем запуске.
    "$tls_panel" --repair-tls-renewal --confirm "$DOMAIN" || TLS_RENEWAL_FAILED=1
  elif ! "$tls_panel" --check-tls-renewal; then
    echo '⚠️ Продление TLS не подтверждено. Настройки существующего сертификата не менялись. Откройте «Доктор» → «Автопродление TLS» и проверьте предложенный план.' >&2
  fi
fi
# TLS renewal: end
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
# HTTPS through REALITY: begin
if panelWebProbe --stable 30 8443 443 8080; then
  echo '  ✓ Службы активны. Сайт через Xray и nginx, сертификат и готовность панели проверены локально. Доступ извне проверьте отдельно.'
else
  VERIFY_FAIL=1
fi
# HTTPS through REALITY: end
if [[ "$CREDS_READY" != "1" ]]; then
  echo "  ✗ панель не применила пароль установщика за 30с (bootstrap не завершён)"
  VERIFY_FAIL=1
else
  echo "  ✓ пароль админа применён (first-login.txt актуален)"
fi
if [[ $VERIFY_FAIL != 0 ]]; then
  echo 'Установка не прошла проверку. Проверьте журнал:' >&2
  echo '    journalctl -u xray -u xkit-panel -u nginx -n 50 --no-pager' >&2
fi
if [[ $TLS_RENEWAL_FAILED == 1 ]]; then
  echo '⚠️ Автопродление TLS не подтверждено. Не переустанавливайте панель. Проверьте Доктор и инструкцию по продлению через SSH.' >&2
  VERIFY_FAIL=1
fi
if [[ -n $DEV_PANEL && ${F2B_FAILED:-0} == 1 ]]; then
  echo 'Fail2ban: не подтверждена защита SSH. Проверьте раздел «Доктор».' >&2
  VERIFY_FAIL=1
fi
if [[ $VERIFY_FAIL != 0 ]]; then
  if [[ -n $DEV_PANEL ]]; then echo 'DEV не активирована. Сохраните текущую SSH-сессию.' >&2; fi
  exit 1
fi

if [[ -n $DEV_PANEL ]]; then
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
echo "$SSH_ACCESS"
SSH_ACCESS=''
echo ""
echo "  Xray:    $XRAY_VER"
echo "  Маскировка: camo-сайт + секретный путь (по умолчанию)"
echo "  Подписки: https://$DOMAIN/<префикс>/<subId> (префикс и ссылки — в панели, раздел Клиенты)"
echo ""
echo "  Сохраните пароль! Сменить можно в панели: Настройки → 🔑"
echo ""