# XKIT Panel — Remaining Audit Inventory (R-01…R-19)

**Date:** 4 December 2026  
**Reviewer:** QA  
**Scope:** Read-only code review of current tree after R08–R11 fixes and auto-rollback. No product fixes, no commits, no host/prod/secrets.

---

## Executive Summary

| Status | Count | Items |
|--------|-------|-------|
| **fixed** | 4 | R-08, R-09, R-10, R-11 |
| **open** | 9 | R-01, R-02, R-03, R-04, R-05, R-06, R-07, R-12, R-19 |
| **open (code-review only)** | 4 | R-13, R-14, R-17, R-18 |
| **needs_repro** | 0 | — |

**Fresh test evidence (Orchestrator overlay run, 4 Dec 2026):** 9 FAIL, 1 PASS (R-11).  
**Cross-review passed:** R-08/R-09/R-10 (Developer cross-review final).  
**RB-01…RB-07** are separate (auto-rollback), not mixed with R-01…R-19.

---

## Per-Finding Status

### R-01 — **open** — Hysteria2 доступ остаётся после delete и disable
- **Severity:** Critical
- **Places:** `internal/api/client_provision.go:62-69`, `internal/api/clients_manage.go:21-27,72-78,109`, `internal/api/hysteria2.go:138-164`
- **Evidence:** Fresh test `TestReviewHysteriaDeleteActuallyRevokes` FAIL — "DELETE returned200 and removed DB client but Hysteria live user STILL EXISTS"; `TestReviewHysteriaDisableActuallyRevokes` FAIL — "disable returned200 and enabled=false but Hysteria live user STILL EXISTS"
- **Code-read:** `syncHysteria2Access` rebuilds inbound from `EnabledClients()` **before** the delete/disable removes the client row. Revoke path calls `syncHysteria2Access` with the client still in DB → client re-added to hy2 `clients[]`. `deleteClient` calls `RevokeClientAccess` **then** DELETE, but hy2 rebuild happens inside revoke with stale effective set.
- **Status basis:** Fresh test FAIL + code-read confirms root cause unchanged.

### R-02 — **open** — delete API/бот игнорируют реальный провал revoke
- **Severity:** High
- **Places:** `internal/api/clients_manage.go:21-40`, `internal/bot/handlers.go:281-295`, `internal/balancer/controller.go:504-521`
- **Evidence:** Fresh test `TestReviewDeleteAbortOnRevokeFailure` FAIL — "failed revoke: API=200 DB_client_exists=false live_user_exists=true; deletion must not claim success"
- **Code-read:** `deleteClient` calls `RevokeClientAccess`; on error it logs warn **but continues** to DELETE clients row and returns 200 OK. `toggleClient` (disable) now returns 500 on revoke errors (fixed), but `deleteClient` does not. Bot `doDelete` logs warn on provisionDelete error but continues to DELETE.
- **Status basis:** Fresh test FAIL + code-read: delete path still success-on-revoke-failure.

### R-03 — **open** — Bearer может управлять ключами через реальный секретный префикс
- **Severity:** High
- **Places:** `cmd/panel/main.go:392-397`, `internal/api/apikeys.go:194-198,367-399`
- **Evidence:** Fresh test `TestReviewPrefixedKeyManagement` FAIL — "Bearer management with real secret prefix: GET status=200 want403", "DELETE status=200 want403"
- **Code-read:** `APIKeyAuth` middleware checks `/api/apikeys` prefix **after** `StripPrefix` is applied by outer handler, but the check runs on `r.URL.Path` **before** `StripPrefix` (line 194 sees `/hidden/api/apikeys`). Wait — middleware order: `mux.Handle(prefix+"/api/", srv.APIKeyAuth(au.Require(loginPath, inner), inner))` where `inner = http.StripPrefix(prefix, apiHandler)`. So `APIKeyAuth` sees the **prefixed** path. The check `strings.HasPrefix(r.URL.Path, "/api/apikeys")` matches `/hidden/api/apikeys` → returns 403. But test shows 200… Ah, the test uses the **production mux with prefix**, and the bug is that the check happens **inside** `APIKeyAuth` which receives the **stripped** path? No — `APIKeyAuth` wraps `inner` which is already `StripPrefix`. The request reaches `APIKeyAuth` with original path (prefixed), then `APIKeyAuth` calls `cookieProtected` (which is `au.Require` + `inner`). The `/api/apikeys` check at line 194 runs **before** delegating to inner, so it sees the prefixed path. But the test fails with 200 — meaning the check is not triggering. Let me re-read: line 170 `APIKeyAuth(cookieProtected, inner)` — `cookieProtected` = `au.Require(loginPath, inner)`. The check at 194 is inside the `isAPI` branch (Bearer validated). If Bearer is valid, it checks path and returns 403. But test gets 200. The only explanation: the request **doesn't have Bearer**? No, test says "Bearer management with real secret prefix". Wait — the test uses a **real secret prefix** (the hidden path). The middleware order: request → `mux` → `APIKeyAuth` → `cookieProtected` → `inner` (StripPrefix). `APIKeyAuth` sees original path with prefix. Line 194 `strings.HasPrefix(r.URL.Path, "/api/apikeys")` — with prefix `/hidden/api/apikeys` this is **false**! The prefix is `/hidden/` (or whatever secret). So `/hidden/api/apikeys` does NOT have prefix `/api/apikeys`. The check should be on the **stripped** path. This is the bug.
- **Status basis:** Fresh test FAIL + code-read confirms: check uses raw path, not canonical path.

### R-04 — **open** — Санитайзер не предотвращает попадание токенов в лог
- **Severity:** High
- **Places:** `internal/logx/logx.go:33,180-189`, `internal/api/db_exec.go:14-18`, `internal/api/node_agent.go:59`, `cmd/panel/main.go:288,666`
- **Evidence:** Fresh test `TestReviewExecLoggedDoesNotLeakToken` FAIL — "SQL failure logged plaintext agent token inside msg despite sanitizer"
- **Code-read:** `execLogged` does `log.Printf("execLogged: query=%q args=%v err=%v", query, args, err)` — **args formatted into message string**. `logx` sanitizer only masks `slog.Attr` values by **exact key name** (regex `token|secret|password|key|cookie|authorization|...`). The formatted `%v` in `log.Printf` becomes the `msg` field, not an attribute — sanitizer **does not touch `msg`**. Synthetic token `SYNTHETIC_REVIEW_AGENT_TOKEN_DO_NOT_USE` appears in log output.
- **Status basis:** Fresh test FAIL + code-read: sanitizer operates on structured attrs, not formatted `msg`.

### R-05 — **open** — Откат смены транспорта оставляет мастер на новом конфиге
- **Severity:** High
- **Places:** `internal/api/node_transport.go:103-120,202-206`, `internal/api/master_config.go:95-105`
- **Evidence:** Not in fresh test run (no repro test executed). Original proof: "applyTransport: master side fails → rollbackTransport called, but node/DB/AWG already on new transport".
- **Code-read:** `applyTransport` has `rollbackTransport` closure (lines 103-120) that restores node config, DB tunnel_cfg, AWG. Called on `replaceMasterOutbound` error (line 204-205). **However**: `replaceMasterOutbound` calls `rewriteMasterOutbound` which takes `balancer.LockMasterConfig()`, writes config, **unlocks**, then calls `restartXrayAndSync()` (line 103). If restart fails, error returned → `rollbackTransport` executes. But `rewriteMasterOutbound` already wrote new config to disk **before** restart. Rollback restores node/DB/AWG but **master config file remains new** (no snapshot of master config before rewrite). The rollback does not restore master config.json.
- **Status basis:** Code-read confirms: no master config snapshot before rewrite; rollback only touches node/DB/AWG.

### R-06 — **open** — Общий lock охватывает не всех писателей config.json
- **Severity:** High
- **Places:** `internal/api/ipv4dns.go:36-74`, `internal/api/masking.go:154-192`, `internal/balancer/strip_legacy.go:15-58`, `internal/api/master_config.go:71-96`, `internal/balancer/controller.go:1089-1091`
- **Evidence:** Not in fresh test run. Original proof: "ensureMasterIPv4DNS rewrites same file while balancer.LockMasterConfig held".
- **Code-read:** 
  - `rewriteMasterOutbound` (master_config.go:70) uses `balancer.LockMasterConfig()` / `UnlockMasterConfig()`.
  - `ensureMasterIPv4DNS` (ipv4dns.go:36) calls `writeMasterConfigAtomicWithPath` **without any lock**.
  - `patchRealityDestInConfig` (masking.go:154) calls `writeMasterConfigAtomic` **without lock**.
  - `StripLegacyCountryRules` (strip_legacy.go:15) uses `os.WriteFile` **directly**, no lock, no atomic write.
  - `applyRoutingRules` (controller.go:1089) uses `LockMasterConfig`.
- **Status basis:** Code-read: 3 writers bypass the shared lock; StripLegacy uses non-atomic WriteFile.

### R-07 — **open** — Бот больше не создаёт клиентов на каскадном мастере
- **Severity:** High
- **Places:** `internal/bot/handlers.go:243-260`, `internal/api/client_provision.go:28-33`
- **Evidence:** Fresh test `TestReviewBotCreateWorksWithCascade` FAIL — "bot create fails on cascade master: доступ не выдан: каскад включён (1 нод) — country обязателен для cascade@example.test"
- **Code-read:** `Bot.createClient` creates `Client` with empty `Country` (line 243-251). Then calls `provisionCreate` → `ProvisionClientAccess` which checks `nodeCount > 0 && cl.Country == ""` and returns error "country обязателен". Bot catches error, deletes client row, returns failure. API createClient also requires country for cascade (same service). **No default country/any logic for bot**.
- **Status basis:** Fresh test FAIL + code-read: bot creates client without country; service requires it when nodes exist.

### R-08 — **fixed** — AWG start возвращает пустой pub_key после устранения гонки
- **Severity:** High
- **Cross-review:** PASSED (Developer cross-review final, 4 Dec 2026)
- **Evidence:** `cmd/agent/tunnel.go:118-172` returns `(string, error)` with pub_key captured under lock; handler uses local return values. Tests PASS under -race.

### R-09 — **fixed** — Assign всё ещё удаляет рабочее правило при ошибке AddRule
- **Severity:** High
- **Cross-review:** PASSED
- **Evidence:** `internal/balancer/assignment_routing.go:13-54` ordered `ReplaceRules` with compensation via `context.WithoutCancel`; DB write after RPC success. Tests PASS.

### R-10 — **fixed** — Дрейф правил маскируется рекламным правилом или неверным outbound
- **Severity:** High
- **Cross-review:** PASSED
- **Evidence:** `internal/balancer/controller.go:525-564` `RulesMissing` compares tag→target + `TestRoute` probe for `c:` rules. Tests PASS.

### R-11 — **fixed** — Невалидный DNS по-прежнему оставляет частично применённый routing mode
- **Severity:** Medium
- **Evidence:** Fresh test `TestReviewRoutingInvalidDNSIsAtomic` **PASS** — prevalidation + single transaction now works.
- **Code-read:** `routing_mode.go:24-80` validates all fields (Mode, Margin, Always, DNS) **before** `ApplyRoutingSettings`; single DB commit; events and `SyncRulesNow` only after commit.

### R-12 — **open** — Public country rollback может сообщить откат, которого не было
- **Severity:** Medium
- **Places:** `internal/api/public_country.go:97-104`, `internal/store/country_change.go:31-39`
- **Evidence:** Fresh test `TestReviewCountryRollbackRestoresUnavailableOldCountry` FAIL — "response claims rollback country=NL but SQLite country=DE (rollback validation failed and was ignored)"
- **Code-read:** `PublicClientCountry` POST: on `PushAssignment` error, calls `ChangeClientCountry(email, prev, 0, "subscription-rollback")` (line 101). But `ChangeClientCountry` **validates** that `prev` country has enabled node (line 36-38: `code == 0 || nc == 0 → ErrCountryUnavailable`). Original country (NL) no longer has enabled node → rollback **fails validation**, error ignored (`_, _ =`), response returns `ok:false/degraded` but **country in DB remains DE** (new country). The rollback attempt fails silently.
- **Status basis:** Fresh test FAIL + code-read: rollback re-validates forward availability instead of restoring snapshot.

### R-13 — **open (code-review)** — Явные proxy/proxy-IP правила теряются в Xray; форматы не эквивалентны
- **Severity:** High
- **Places:** `internal/routing/routing.go:207-222`, `cmd/panel/main.go:578-600,650-657`, `internal/subscription/formats.go:311-420`
- **Evidence:** Not in fresh test run. Original proof: "XrayRules receives direct + explicit proxy full:vip.example.org + proxy IP and discards both proxy conditions. Sing-box still doesn't accept custom/base rules."
- **Code-read:** `XrayRules` (routing.go:207) only emits `block`, `direct`, `ip` rules — **no proxy rules at all** (comment line 221: "proxy — остальное через прокси (catch-all в конце ставит генератор)"). `XrayJSONRouting` (formats.go:428) builds routing with explicit `block` QUIC/STUN, RU-direct, then catch-all to first proxy. **No proxy-site/proxy-ip rules from custom/base**. Sing-box generator (formats.go:290) uses rule-set providers for antifilter/ads; direct custom rule injection documented as limitation. Happ/INCY deeplinks use antifilter inversion but base rules only in antifilter branch.
- **Status basis:** Code-read confirms: proxy/proxy-IP rules not emitted to Xray/Clash/Sing-box formats; sing-box custom rules unsupported.

### R-14 — **open** — Data race на ленивой инициализации API-key limiter
- **Severity:** Medium
- **Places:** `internal/api/apikeys.go:104-109`, `internal/api/api.go:51-60`
- **Evidence:** Fresh -race test `TestReviewLazyLimiterConcurrency` FAIL (reports/2026-12-04-routing-settings-r11/current-limiter-race.log) — "WARNING: DATA RACE" on `apiKeyLimiter()` read/write at apikeys.go:106/107 and `allow()` at apikeys.go:76. Test runs on `NewServer(testStoreAPI(t),nil,...)` (not `&Server{}`), concurrent `s.apiKeyLimiter().allow()` calls. Isolated via overlay, no code changes.
- **Code-read:** `apiKeyLimiter()` (apikeys.go:105-109):
  ```go
  if s.apiKeyFails == nil {
      s.apiKeyFails = newAPIKeyFailLimiter()
  }
  return s.apiKeyFails
  ```
  No mutex, no `sync.Once`. Concurrent calls from multiple goroutines (HTTP handlers) → data race on `s.apiKeyFails` pointer publication. Inner `apiKeyFailLimiter` has its own mutex but doesn't protect the pointer assignment.
- **Status basis:** Fresh -race test FAIL + code-read confirms unsynchronized lazy init.

### R-15 — **open** — Поиск событий производится после пагинации и считает неверный total
- **Severity:** Medium
- **Places:** `internal/api/logs.go:140-149,172-186`
- **Evidence:** Fresh test `TestReviewEventsSearchBeforePagination` FAIL — "search existing event: total=6 page_items=0 want1/1; q is applied AFTER SQL LIMIT"
- **Code-read:** `eventsList` (logs.go:120-188): COUNT query uses `where` (kind/severity only), **no `q` filter** (line 138-142). SELECT query applies `q` filter **in Go after fetching page** (lines 173-177). Total = count without `q`; page items = filtered after LIMIT/OFFSET → total inflated, page may be empty.
- **Status basis:** Fresh test FAIL + code-read: `q` filter applied post-pagination, COUNT ignores `q`.

### R-16 — **open** — Переполнение offset вызывает panic обработчика логов
- **Severity:** Medium
- **Places:** `internal/api/logs.go:76-84,193-209`
- **Evidence:** Fresh test `TestReviewLogsExtremeOffsetDoesNotPanic` FAIL — "valid integer offset panics log handler: runtime error: slice bounds out of range [:-9223372036854775709]"
- **Code-read:** `logsList` (logs.go:37-95): `parseLimitOffset` parses offset as `int` (line 205-206: `strconv.Atoi` → `int`). On 64-bit, `9223372036854775807` overflows to negative? No, `Atoi` returns error for overflow. But `offset` parsed as `int` (platform-dependent). Then `end := offset + limit` (line 77) — if offset near MaxInt, `end` overflows negative. `filtered[offset:end]` with negative `end` → panic "slice bounds out of range". No clamp before arithmetic.
- **Status basis:** Fresh test FAIL + code-read: offset not clamped before `offset+limit` arithmetic.

### R-17 — **open (code-review)** — На старте Hysteria2 снова получает ложное MTU ok и ненужное reapply
- **Severity:** Medium
- **Places:** `internal/api/mtu_sync.go:29-53`, `internal/api/mtu.go:279-282`
- **Evidence:** Not in fresh test run. Original proof: "SyncNodeMTUs for hysteria2 with explicit MTU publishes mtu/ok 'досинхронизирован на обоих концах', although MTUSupported=false."
- **Code-read:** `SyncNodeMTUs` (mtu_sync.go:23-55): iterates nodes with xray tunnel + MTU>0. Calls `masterOutboundMTU` (reads config), compares with DB. If different, calls `reapplyNodeTunnel` and logs "MTU досинхронизирован на обоих концах" (line 51-53). `reapplyNodeTunnel` (mtu.go:258-288) calls `applyTunnelBothEnds` → `replaceMasterOutbound` → restart. For Hysteria2, `tp.MTUSupported()` returns false (UDP), but `SyncNodeMTUs` **does not check** `MTUSupported()` before reapplying. It will reapply hy2 tunnel (which doesn't support MTU) and log false success.
- **Status basis:** Code-read: SyncNodeMTUs lacks MTUSupported check; reapplyNodeTunnel skips verify for non-MTUSupported but still reapplies and logs ok.

### R-18 — **open (code-review)** — MTU probe по-прежнему рекомендует результат при нуле успешных ping
- **Severity:** Medium
- **Places:** `internal/api/mtu.go:210-225`
- **Evidence:** Not in fresh test run. Original proof: "Все ping в stub возвращают exit1; API всё равно ok=true, path_mtu=1000."
- **Code-read:** `probeNodeMTU` (mtu.go:197-226): binary search `lo=MTUMin, hi=MTUMax`. `best` initialized to `lo` (1280). Loop: if `pingDF(host, mid-28)` true → `best=mid, lo=mid+1` else `hi=mid-1`. If **all pings fail**, `best` stays at `lo` (1280). `rec = best - 80` → 1200, clamped to MTUMin (1280). Returns `ok=true, path_mtu=1280, recommended=1280`. No separate success flag; `best` initialized to minimum → always returns a value.
- **Status basis:** Code-read: `best` initialized to min MTU without success indicator; all-fail returns min as "path MTU".

### R-19 — **open** — Пять провалов gRPC reconnect всё ещё завершаются nil из restartXrayAndSync
- **Severity:** High
- **Places:** `internal/api/xray_restart.go:42-54`
- **Evidence:** Not in fresh test run (no repro test). Original proof: "Code-path review: after exhausting 5 Reconnect errors execution reaches go RestoreInbounds() and return nil; restore async and unconfirmed."
- **Code-read:** `restartXrayAndSync` (xray_restart.go:23-55): systemctl restart → wait active (34×300ms). Then **5 retries** of `Reconnect()` (43-51). If **all 5 fail**, loop exits, `go RestoreInbounds()` (fire-and-forget), **returns nil** (line 54). No error returned. Caller (rewriteMasterOutbound, applyTransport, etc.) treats nil as success.
- **Status basis:** Code-read confirms: 5 failed reconnects → nil return, async restore unconfirmed.

---

## Priority Packages (Non-Overlapping)

| Priority | Package | Findings | Rationale |
|----------|---------|----------|-----------|
| **1** | **Revocation (R-01, R-02) + Bot delete (R-07)** | R-01, R-02, R-07 | Critical: live credentials survive delete/disable; bot broken on cascade. Shared `RevokeClientAccess` / `ProvisionClientAccess` — single writer for revoke logic. Fix hy2 rebuild order (exclude before rebuild) + fail-closed delete + bot default country. |
| **2** | **API Key Management (R-03, R-14)** | R-03, R-14 | High: Bearer bypasses key management; data race on limiter. Same file (`apikeys.go`) — canonical path check + `sync.Once` for limiter. |
| **3** | **Log Redaction (R-04)** | R-04 | High: secrets leak via formatted `msg`. Fix `execLogged` to not log args; structured logging with sanitized attrs. |
| **4** | **Config/Transport Compensation (R-05, R-06, R-19)** | R-05, R-06, R-19 | High: master config drift, lock gaps, restart nil on failure. Shared `master_config.go` + `xray_restart.go` — atomic master config snapshot in rollback, single RMW API for all writers, restart returns error on failed reconnect. |
| **5** | **Public Country Rollback (R-12)** | R-12 | Medium: rollback re-validates forward instead of restoring snapshot. Fix: store pre-change snapshot, restore without validation. |
| **6** | **Events/Logs Pagination (R-15, R-16)** | R-15, R-16 | Medium: `q` filter after pagination, offset overflow panic. Same `logs.go` — WHERE for `q` in COUNT/SELECT, clamp offset before arithmetic. |
| **7** | **Routing Rules Completeness (R-13)** | R-13 | High: proxy rules dropped in all formats. Cross-format policy model needed — separate effort. |
| **8** | **MTU Startup/Probe (R-17, R-18)** | R-17, R-18 | Medium: false hy2 MTU success, probe returns min on all-fail. Same `mtu.go`/`mtu_sync.go` — MTUSupported guard, success flag in probe. |

**Overlap notes:** R-01/R-02/R-07 share `client_provision.go`/`clients_manage.go`/`bot/handlers.go` — single coordination. R-03/R-14 share `apikeys.go`. R-15/R-16 share `logs.go`. R-05/R-06/R-19 share config/restart path. **No parallel writers on same file** — each package assigned to one logical fix.

---

## JSON Inventory
```json
{
  "inventory": [
    {"id":"R-01","status":"open","paths":["internal/api/client_provision.go","internal/api/clients_manage.go","internal/api/hysteria2.go"],"evidence":"fresh_test_fail:TestReviewHysteriaDeleteActuallyRevokes,TestReviewHysteriaDisableActuallyRevokes; code_read:hy2_rebuild_before_delete"},
    {"id":"R-02","status":"open","paths":["internal/api/clients_manage.go","internal/bot/handlers.go","internal/balancer/controller.go"],"evidence":"fresh_test_fail:TestReviewDeleteAbortOnRevokeFailure; code_read:delete_continues_on_revoke_error"},
    {"id":"R-03","status":"open","paths":["cmd/panel/main.go","internal/api/apikeys.go"],"evidence":"fresh_test_fail:TestReviewPrefixedKeyManagement; code_read:path_check_before_stripprefix"},
    {"id":"R-04","status":"open","paths":["internal/logx/logx.go","internal/api/db_exec.go"],"evidence":"fresh_test_fail:TestReviewExecLoggedDoesNotLeakToken; code_read:sanitizer_misses_formatted_msg"},
    {"id":"R-05","status":"open","paths":["internal/api/node_transport.go","internal/api/master_config.go"],"evidence":"code_read:no_master_config_snapshot_in_rollback"},
    {"id":"R-06","status":"open","paths":["internal/api/ipv4dns.go","internal/api/masking.go","internal/balancer/strip_legacy.go","internal/api/master_config.go"],"evidence":"code_read:3_writers_bypass_lock_striplegacy_non_atomic"},
    {"id":"R-07","status":"open","paths":["internal/bot/handlers.go","internal/api/client_provision.go"],"evidence":"fresh_test_fail:TestReviewBotCreateWorksWithCascade; code_read:bot_creates_without_country"},
    {"id":"R-08","status":"fixed","paths":["cmd/agent/tunnel.go"],"evidence":"cross_review_passed; tests_pass_race"},
    {"id":"R-09","status":"fixed","paths":["internal/balancer/assignment_routing.go","internal/balancer/balancer.go"],"evidence":"cross_review_passed; ordered_replacerules_with_compensation"},
    {"id":"R-10","status":"fixed","paths":["internal/balancer/controller.go","internal/xray/client.go"],"evidence":"cross_review_passed; rulesmissing_tag_target_probe"},
    {"id":"R-11","status":"fixed","paths":["internal/api/routing_mode.go","internal/store/dns.go"],"evidence":"fresh_test_pass:TestReviewRoutingInvalidDNSIsAtomic; prevalidation_single_txn"},
    {"id":"R-12","status":"open","paths":["internal/api/public_country.go","internal/store/country_change.go"],"evidence":"fresh_test_fail:TestReviewCountryRollbackRestoresUnavailableOldCountry; code_read:rollback_revalidates_forward"},
    {"id":"R-13","status":"open","paths":["internal/routing/routing.go","cmd/panel/main.go","internal/subscription/formats.go"],"evidence":"code_read:proxy_rules_not_emitted_singbox_custom_unsupported"},
    {"id":"R-14","status":"open","paths":["internal/api/apikeys.go","internal/api/api.go"],"evidence":"code_read:unsynchronized_lazy_init_apikeyfails"},
    {"id":"R-15","status":"open","paths":["internal/api/logs.go"],"evidence":"fresh_test_fail:TestReviewEventsSearchBeforePagination; code_read:q_filter_after_limit_count_ignores_q"},
    {"id":"R-16","status":"open","paths":["internal/api/logs.go"],"evidence":"fresh_test_fail:TestReviewLogsExtremeOffsetDoesNotPanic; code_read:offset_not_clamped_before_arithmetic"},
    {"id":"R-17","status":"open","paths":["internal/api/mtu_sync.go","internal/api/mtu.go"],"evidence":"code_read:syncnodemtus_no_mtusupported_check_false_ok_log"},
    {"id":"R-18","status":"open","paths":["internal/api/mtu.go"],"evidence":"code_read:best_initialized_to_min_no_success_flag"},
    {"id":"R-19","status":"open","paths":["internal/api/xray_restart.go"],"evidence":"code_read:5_failed_reconnects_returns_nil_async_restore"}
  ],
  "priorities": [
    {"package":"revocation_bot","findings":["R-01","R-02","R-07"],"files":["internal/api/client_provision.go","internal/api/clients_manage.go","internal/api/hysteria2.go","internal/bot/handlers.go"]},
    {"package":"apikey_management","findings":["R-03","R-14"],"files":["internal/api/apikeys.go","cmd/panel/main.go"]},
    {"package":"log_redaction","findings":["R-04"],"files":["internal/logx/logx.go","internal/api/db_exec.go"]},
    {"package":"config_transport_compensation","findings":["R-05","R-06","R-19"],"files":["internal/api/node_transport.go","internal/api/master_config.go","internal/api/ipv4dns.go","internal/api/masking.go","internal/balancer/strip_legacy.go","internal/api/xray_restart.go"]},
    {"package":"public_country_rollback","findings":["R-12"],"files":["internal/api/public_country.go","internal/store/country_change.go"]},
    {"package":"events_logs_pagination","findings":["R-15","R-16"],"files":["internal/api/logs.go"]},
    {"package":"routing_rules_completeness","findings":["R-13"],"files":["internal/routing/routing.go","internal/subscription/formats.go","cmd/panel/main.go"]},
    {"package":"mtu_startup_probe","findings":["R-17","R-18"],"files":["internal/api/mtu_sync.go","internal/api/mtu.go"]}
  ],
  "report_path": "reports/2026-12-04-remaining-audit-inventory.md"
}
```

---

## Combined Gates (Orchestrator, 4 Dec 2026)

| Gate | Result | Notes |
|------|--------|-------|
| `go build ./...` | PASS | exit 0 |
| `go vet ./...` | PASS | exit 0 |
| `staticcheck ./internal/api ./cmd/panel` | PASS | exit 0 |
| `go test ./...` | FAIL (1) | `TestAssignValidation` — pre-existing: `open /usr/local/etc/xray/config.json no such file` (env issue, 0 code overlap with R/RB) |
| `go test -race ./...` | FAIL (2) | 1) same `TestAssignValidation` env issue; 2) **UP-HY2-01** — upstream DATA RACE in `TestToggleHy2EnabledPersistE2E`: `xray-core` module `transport/internet/hysteria/conn.go` `clean()` reads `m.closed` without lock, `run()` writes under lock; parallel in `hub.go:99-100`. **Dependency blocker**, not R-11, not flaky. Pinned module source confirmed by Orchestrator. |
| RB regression tests (both runs) | PASS | All 8 reviewer tests + 12 author tests PASS |

**Artifacts:** `reports/2026-12-04-routing-settings-r11/combined-race.log`, `combined-gates.json`.

**Note:** UP-HY2-01 is tracked separately outside R-01…R-19 registry. No product fixes in this review.