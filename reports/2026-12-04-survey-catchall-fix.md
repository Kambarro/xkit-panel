# Общий catch-all для survey и балансировщика

4 декабря 2026 года. Реализация Orchestrator; отдельное согласие владельца: «Предложение принято». Локально, без commit/push/deploy.

## Вердикт

**Дефект воспроизведён и исправлен.** Настоящий `insertSurveyRule` передавал survey-правило после `network:tcp,udp` catch-all, и живой in-process Xray выбирал `direct` вместо цели замера. Теперь survey и балансировщик делегируют распознавание fallback одному `xray.IsCatchAllRule`.

Реализация и scoped gates PASS. Независимое cross-review этого дополнительного изменения ещё не принято; релиз готовым не объявлен.

## Причина

Два одинаково названных helper разошлись: balancer распознавал network-only fallback, API survey — только `port:0-65535`. `insertSurveyRule` при отсутствии распознанного fallback выбирал idx=len(rules), то есть добавлял правило ПОСЛЕ catch-all. Registry merge не перемещал уже присутствующий ruleTag выше: он предотвращает дублирование, а не исправляет порядок существующего элемента.

В репро с двумя последовательными survey A/B после второй вставки правило A, добавленное из registry, оказывалось выше fallback, а B оставалось ниже. Поэтому проверка только сохранения чужого survey не ловила неправильный маршрут текущего замера.

## Исправление

- `internal/xray/catchall.go`: единственная реализация `IsCatchAllRule` для широких port/network fallback. Условия user/inbound/domain/IP/source/port/protocol/attributes/local/vlessRoute/process/OS не теряются и не объявляются catch-all.
- `internal/api/node_survey.go` и `internal/balancer/controller.go`: прежние private helper — только тонкие вызовы общей функции; дублирующей логики нет.
- Survey читает существующий `masterConfigPath` вместо захардкоженного литерала того же default пути. Это даёт реальный handler-path test на локальном config fixture без записи `/usr/local/etc/xray/config.json`. Production default не изменён.
- Только комментарий `RulesMissing` уточнён: false включает непроверенное состояние при read/RPC error и не является health assertion. Runtime-поведение этого bool-контракта не менялось.

Файлы авто-отката, main/UI и internal/amnezia не затрагивались.

## Проверки

`reports/2026-12-04-survey-catchall/`:
- `red.log`: настоящий insertSurveyRule + настоящий Xray TestRoute — для network-only survey B/TCP и B/UDP выбирался direct; B располагался после fallback. Port-based контрольный сценарий уже проходил.
- `green.log`: те же сценарии после общего helper — PASS.
- `gates.json`, полные `*.log`, `source-sha256.json`: реальные команды, exit codes и хеши проверенных source files.

Все итоговые команды exit **0**:
- `go build ./internal/xray ./internal/balancer ./internal/api`
- `go vet ./internal/xray ./internal/balancer ./internal/api`
- `staticcheck ./internal/xray ./internal/balancer ./internal/api`
- targeted `go test -race -json` по трём пакетам: catch-all, survey, R09/R10, RulesMissing, ordered replacement tests — 20 top-level PASS, failures=[];
- отдельный `TestSurveyNetworkCatchAllLiveRoute` под `-race -count=5` — PASS во всех повторах;
- `git diff --check` — exit 0.

Табличный `internal/xray/catchall_test.go` проверяет port/network fallback и ограничивающие условия. Интеграционный `internal/api/survey_catchall_live_test.go` вызывает настоящий insertSurveyRule дважды, проверяет native TestRoute для TCP/UDP обоих survey, порядок относительно fallback, сохранение чужого per-user правила и неизменность файла config.

## Границы

- Native TestRoute — проверка решения живого роутера, НЕ реальная скорость/RTT и НЕ межсерверный трафик. Remote SSH, curl benchmark, iptables/TUN, production и мастер не запускались.
- Поведение registry при ошибке ReplaceRules не менялось этим пакетом. Исправлен порядок вставки, а не транзакционность всей процедуры survey.
- Полная suite текущего объединённого дерева не выдана за пройденную: здесь scoped gates, а полный ./... отдельным шагом после проверки завершённого auto-rollback.

## Разбор независимого QA `deleg_c22a0dc0`

Сырые пять замечаний не приняты автоматически:

1. **Historical base fallback:** не новая регрессия общего builder. В frozen snapshot `controller.go:704–706` уже выбирал list[0], когда country assignment отсутствовал. Tag кодирует запрошенную страну, не географию fallback-ноды. Это сохранение прежнего временного fallback до reevaluate; превращать его в принудительный отказ без отдельного product-решения нельзя.
2. **Catch-all divergence:** подтверждён реальным репро, исправлен этим пакетом. Уточнение к QA: при false API не вставлял перед fallback, а выбирал конец списка — именно это показал native route.
3. **Errors→false in RulesMissing:** известный bool-контракт fail-closed read path, а не доказанная новая regression. Нельзя запускать destructive repair из-за недоступного store/RPC. Отсутствие tri-state/отдельной диагностики остаётся ограничением наблюдаемости; false не обещает подтверждённого здоровья.
4. **Caller deadline in TestRoute:** тот же unknown-on-error контракт, не независимый баг. Watch использует 5-second context и повторяет проверку по тикеру. Если ListRule уже показал отсутствующий tag/неправильную target, метод возвращает true ДО TestRoute, поэтому пример «таймаут TestRoute скрыл отсутствующий tag» не соответствует этому пути.
5. **Lock inversion через rewriteMasterOutbound:** предложенная цепочка не подтверждается исходником. `master_config.go:96` освобождает masterConfigMu, `restartXrayAndSync` вызывается на строке 103. QA-предположение о вызове SyncRulesNow под этим lock не выполняется в указанном методе. Это не доказательство отсутствия всех возможных deadlock, только опровержение приведённого repro.

Оставшиеся ограничения R09/R10 — отдельно в `2026-12-04-balancer-r09-r10-fixes.md`; эти замечания не обосновывают автоматическое изменение failover или игнорирование дедлайна shutdown.
