import json
from pathlib import Path
import subprocess
import time

# Финальные ворота пакетов R-01…R-19 (волны 1–4).
# -skip убирает только известный шум окружения (TestAssignValidation требует
# /usr/local/etc/xray/config.json).
# UP-HY2-01 (гонка внутри xray-core/transport/internet/hysteria) НЕ скипается:
# решение владельца от 2026-12-04 — держать видимой, вернуться при обновлении ядра.
# Подробности и чек-лист после апгрейда: docs/known-upstream-issues.md.
# Поэтому final-race может оставаться красным ровно на TestToggleHy2EnabledPersistE2E —
# это ожидаемо и не является регрессией панели.
ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent

commands = [
    ('final-build', ['go', 'build', './...']),
    ('final-vet', ['go', 'vet', './...']),
    ('final-staticcheck', ['/home/hermes/go/bin/staticcheck', './...']),
    ('final-tests', ['go', 'test', '-json', './...', '-count=1', '-timeout=900s',
                     '-skip', 'TestAssignValidation']),
    ('final-race', ['go', 'test', '-race', '-json', './...', '-count=1', '-timeout=900s',
                    '-skip', 'TestAssignValidation']),
]

results = []
for name, cmd in commands:
    start = time.monotonic()
    log_path = OUT / (name + '.log')
    with log_path.open('w') as log:
        proc = subprocess.run(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
    rows = []
    for line in log_path.read_text(errors='replace').splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            pass
    result = {
        'gate': name,
        'cmd': cmd,
        'exit_code': proc.returncode,
        'seconds': round(time.monotonic() - start, 2),
        'failures': [{k: r[k] for k in ('Package', 'Test') if k in r}
                     for r in rows if r.get('Action') == 'fail'],
        'package_pass': [r['Package'] for r in rows
                         if r.get('Action') == 'pass' and not r.get('Test')],
        'top_level_passes': sum(1 for r in rows
                                if r.get('Action') == 'pass' and r.get('Test')
                                and '/' not in r['Test']),
    }
    results.append(result)
    (OUT / 'final-gates.json').write_text(json.dumps(results, indent=2))
    print(json.dumps(result), flush=True)

print('FINAL_GATES_COMPLETE', flush=True)