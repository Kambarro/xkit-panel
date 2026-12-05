#!/usr/bin/env bash
# XKIT Panel — штатное удаление (идея из обзора mikan: uninstall из коробки).
#
# По умолчанию удаляет ТОЛЬКО саму панель (сервис + бинарник), данные сохраняет:
# база, конфиги xray, TLS-сертификаты, бэкапы остаются на месте.
#
#   ./uninstall.sh --yes            # убрать панель, данные сохранить
#   ./uninstall.sh --yes --purge    # убрать панель И данные (/var/lib/xkit-panel)
#
# Что скрипт НЕ делает (осознанно):
#   - не удаляет Xray и его конфиги (/usr/local/etc/xray) — на мастере он может
#     обслуживать не только панель;
#   - не трогает ноды: на каждой ноде агент удаляется отдельно
#     (systemctl disable --now xkit-agent && rm /usr/local/bin/xkit-agent);
#   - не снимает fail2ban/ufw-правила.
#
# Требует root. Идемпотентен: повторный запуск не ломается.

set -euo pipefail

SERVICE="xkit-panel"
BIN="/usr/local/bin/xkit-panel"
DATA_DIR="/var/lib/xkit-panel"
UNIT_PATHS=("/etc/systemd/system/${SERVICE}.service" "/lib/systemd/system/${SERVICE}.service")

confirm=""
purge=""

for arg in "$@"; do
  case "$arg" in
    --yes|-y) confirm="yes" ;;
    --purge)  purge="yes" ;;
    -h|--help)
      sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "неизвестный аргумент: $arg (см. --help)" >&2
      exit 2
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "нужен root: sudo $0 $*" >&2
  exit 1
fi

if [[ -z "$confirm" ]]; then
  echo "Это удалит панель XKIT Panel с этого сервера."
  echo "  сервис:   ${SERVICE}"
  echo "  бинарник: ${BIN}"
  [[ -n "$purge" ]] && echo "  данные:   ${DATA_DIR} (--purge)"
  echo
  echo "Подтвердите: $0 --yes${purge:+ --purge}"
  exit 1
fi

echo "== 1/4 остановка сервиса =="
systemctl stop "${SERVICE}" 2>/dev/null || echo "  сервис не запущен"
systemctl disable "${SERVICE}" 2>/dev/null || echo "  сервис не был включён"

echo "== 2/4 удаление unit-файла =="
for unit in "${UNIT_PATHS[@]}"; do
  if [[ -f "$unit" ]]; then
    rm -f "$unit"
    echo "  удалён $unit"
  fi
done
systemctl daemon-reload

echo "== 3/4 удаление бинарника =="
if [[ -f "$BIN" ]]; then
  rm -f "$BIN"
  echo "  удалён $BIN"
else
  echo "  бинарник уже отсутствует"
fi

echo "== 4/4 данные =="
if [[ -n "$purge" ]]; then
  if [[ -d "$DATA_DIR" ]]; then
    # страховочная копия перед удалением — восстановима без панели
    backup="/root/xkit-panel-data-$(date +%Y%m%d-%H%M).tar.gz"
    # A-22: при провале страховочного архива данные НЕ удаляем.
    if ! tar -czf "$backup" -C "$(dirname "$DATA_DIR")" "$(basename "$DATA_DIR")"; then
      echo "ОШИБКА: страховочный архив не создан ($backup) — данные НЕ удалены." >&2
      echo "Исправьте причину (место на диске/права) и повторите, либо удалите $DATA_DIR вручную." >&2
      exit 1
    fi
    if [[ ! -s "$backup" ]]; then
      echo "ОШИБКА: архив пуст ($backup) — данные НЕ удалены." >&2
      exit 1
    fi
    rm -rf "$DATA_DIR"
    echo "  данные удалены (страховочная копия: $backup, $(du -h "$backup" | cut -f1))"
  else
    echo "  каталога данных нет"
  fi
else
  echo "  данные сохранены: $DATA_DIR (удалить: --purge)"
fi

echo
echo "Готово. Панель удалена."
echo "Осталось намеренно: /usr/local/etc/xray (ядро и его конфиги), сертификаты, бэкапы в /root."
echo "Агенты на нодах удаляются отдельно на каждой ноде."