#!/usr/bin/env bash
# Проверка применения MTU на обоих концах (мастер outbound + нода inbound).
# Читает конфиг мастера по SSH и (если доступна) конфиг ноды; сверяет с БД.
# Ничего не меняет — только отчёт. Использование:
#   ./scripts/verify-mtu.sh            # только мастер
#   NODE_SSH=root@node.example.com ./scripts/verify-mtu.sh   # + нода
set -uo pipefail

MASTER="${MASTER_SSH:?укажите адрес мастера: MASTER_SSH=root@host ./scripts/verify-mtu.sh}"
# если задан SSHPASS — идём через sshpass (пароль из secrets, в чат не выводится)
SSH_PRE=()
if [[ -n "${SSHPASS:-}" ]]; then
  SSH_PRE=(sshpass -e)
  export SSHPASS
fi
KEY="${XKIT_MASTER_KEY:-$HOME/.ssh/xkit_master}"
SSH_OPTS=(-i "$KEY" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=12)
DB="/var/lib/xkit-panel/panel.db"
CFG="/usr/local/etc/xray/config.json"

echo "== мастер: outbound'ы нод =="
"${SSH_PRE[@]}" ssh "${SSH_OPTS[@]}" "$MASTER" "python3 - <<'PY'
import json
c=json.load(open('$CFG'))
for o in c.get('outbounds',[]):
    if o.get('tag','').startswith('node-'):
        st=o.get('streamSettings',{}) or {}
        print(o['tag'], st.get('network'), st.get('security'), 'mtu=', (st.get('sockopt') or {}).get('mtu'))
PY"

echo
echo "== БД: nodes.mtu =="
"${SSH_PRE[@]}" ssh "${SSH_OPTS[@]}" "$MASTER" "sqlite3 $DB 'SELECT id||\" mtu=\"||COALESCE(mtu,0) FROM nodes;'"

echo
echo "== события MTU (последние 5) =="
"${SSH_PRE[@]}" ssh "${SSH_OPTS[@]}" "$MASTER" "sqlite3 $DB \"SELECT datetime(ts,'unixepoch','+3 hours'),substr(kind,1,20),severity,substr(message,1,70) FROM events WHERE kind LIKE '%mtu%' ORDER BY rowid DESC LIMIT 5;\""

if [[ -n "${NODE_SSH:-}" ]]; then
  echo
  echo "== нода: inbound'ы (sockopt.mtu) =="
  "${SSH_PRE[@]}" ssh "${SSH_OPTS[@]}" "$NODE_SSH" "python3 - <<'PY'
import json
c=json.load(open('/usr/local/etc/xray/config.json'))
for ib in c.get('inbounds',[]):
    st=ib.get('streamSettings',{}) or {}
    print(ib.get('tag'), st.get('network'), 'mtu=', (st.get('sockopt') or {}).get('mtu'))
PY"
fi

echo
echo "Ожидаемо: у каждой ноды в БД mtu=N → в outbound мастера и в inbound ноды sockopt.mtu=N."
echo "Если значение есть в БД, но НЕ в конфиге — баг применения (событие mtu должно быть error, не ok)."