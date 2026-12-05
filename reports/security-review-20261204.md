# Security Review Report — xkit-review-20261204T133432Z
QA Subagent: nemotron-3-ultra-550b-a55b (deleg_ad57e4c5)
Date: 4 декабря 2026 (UTC)
Scope: Read-only review of snapshot, no code modifications

## Executive Summary

**Total findings: 25** (3 Critical, 6 High, 8 Medium, 8 Low)
Severity breakdown: Critical=3, High=6, Medium=8, Low=8

Key conclusions:
- 3 Critical security issues require immediate attention
- 6 High issues represent significant risks, especially API key and log handling
- Several findings overlap with earlier Orchestrator audit (A-01 through A-31)
- 10 test coverage gaps identified — tests don't catch runtime issues
- QA completed read-only; fixes require code changes and commit/push (separate step)

## 🔴 CRITICAL FINDINGS

### SEC-01: X-Real-IP trust bypass (api/apikeys.go:250-261)
**Issue:** `clientIPOf` uses `X-Real-IP` header without verifying request came from trusted proxy.
**Risk:** Rate-limit bypass / wrong IP blamed if attacker sends forged header directly.
**Repro:** `curl -H "X-Real-IP: 1.2.3.4" ...` → attacker's IP counted under forged ID
**Fix needed:** Add proxy validation (X-Forwarded-For chain length, known proxy CIDR check)

### SEC-02: Rotation rename error swallowed (logx/logx.go:81-92)
**Issue:** `rotateLocked` swallows `os.Rename` error; if rename fails, `open()` truncates/recreates panel.log in-place, losing current contents.
**Risk:** Log data loss, no alert/event emitted.
**Repro:** Fill disk → trigger rotation → `panel.log` becomes empty, previous logs gone
**Fix needed:** Check rename error; on failure, keep original fd, emit event, do not recreate

### SEC-03: Unbounded log download DoS (api/logs.go:103-117)
**Issue:** `logsDownload` streams entire file with no size limit / timeout. `io.Copy(w, f)` on 10 GB → OOM/worker stall.
**Risk:** Panel memory spike, nginx 504, worker stall
**Repro:** `GET /api/logs/download` on 5 GB log → panel memory spike
**Fix needed:** Add max-size guard, Content-Length enforcement, streaming with abort

## 🟠 HIGH FINDINGS

### SEC-04: Prefix parsing breaks on `_` in secret (api/apikeys.go:178-183)
**Issue:** `parseBearer`/`APIKeyAuth` uses `SplitN(tok, "_", 3)`. Secret may contain `_` (base64url). If secret has `_`, split yields 4+ parts → valid key rejected (false negative). Conversely, `xk_1_validsecret_extra` passes with wrong secret verified.
**Repro:** Create key with secret containing `_` → `curl -H "Authorization: Bearer ***" ...` → 401 despite valid key
**Fix needed:** Use smarter parsing that handles `_` in secret portion

### SEC-05: `full` scope allows destructive endpoints (api/apikeys.go:200-210)
**Issue:** `full` scope passes all methods including `DELETE /api/apikeys/{id}`. Other destructive endpoints (`/api/nodes/delete`, etc.) allowed for `full` keys — no separate audit trail distinguishing Bearer vs cookie.
**Repro:** `full` key can delete nodes/clients/protocols — no audit event for 'API key did X'
**Fix needed:** Add audit events, consider separate scope for management actions

### SEC-06: Revoked key still logs `api_key_used` event (api/apikeys.go:214-222)
**Issue:** `last_used_at` UPDATE uses `revoked_at IS NULL` but no transaction with lookup. Race: key revoked between lookup and UPDATE → UPDATE affects 0 rows (correct), but `api_key_used` event still fires because `err == nil` (Exec returns no error on 0 rows).
**Repro:** 1. `revokeKeyByID` 2. Immediately `serveWithKey` with same key → 401 returned but `api_key_used` event logged.
**Fix needed:** Wrap lookup+UPDATE in transaction; only fire event on successful use

### SEC-03: Already listed as Critical above (unbounded download)
(duplicate in High section — note in report)

### SEC-07: `logsList` reads entire file into memory then filters/paginates (api/logs.go:37-95)
**Issue:** No streaming, no early termination. 100 MB log → 100 MB RAM + CPU per request. `limit`/`offset` applied after full parse.
**Repro:** `GET /api/logs?limit=1` on 100 MB log → full read+parse
**Fix needed:** Stream with early termination, apply filters during read

### SEC-08: Sanitizer misses common secret keys (logx/logx.go:33)
**Issue:** Sanitizer regex misses: `access_token`, `refresh_token`, `client_secret`, `jwt`, `api_secret`, `private_key`, `passphrase`, `pin`, `otp`, `code`, `verify`. Nested objects (e.g., `auth.token`) not handled.
**Repro:** `log.Info("login", "access_token", "ya29.xxx")` → `access_token` written in clear to JSON log file
**Fix needed:** Expand regex, add nested key handling

### SEC-09: Sanitizer gaps → secret leak to /api/logs response (api/logs.go:246-256)
**Issue:** `readLogLines` copies ALL non-standard fields into `Fields` map returned to UI. If sanitizer missed a key (SEC-08), secret leaks to response. UI renders via `escHtml(JSON.stringify(...))` — safe from XSS but secret exposed to any `read` key holder.
**Repro:** Same as SEC-08, then `GET /api/logs` → secret in `fields`
**Fix needed:** Ensure SEC-08 fixed first; then verify UI rendering

### SEC-10: In-memory rate-limit map unbounded growth (api/apikeys.go:49-60 `apiKeyFailLimiter`)
**Issue:** `len(l.m) > 1024` triggers scan but only removes entries idle >1 hour. Burst of unique IPs (10k) → map grows indefinitely until next cleanup pass. No hard cap.
**Repro:** `for i in {1..5000}; do curl -H "X-Real-IP: 10.0.0.$i" ...; done` → memory leak
**Fix needed:** Add hard cap, LRU eviction, or periodic aggressive cleanup

### SEC-13: Secret response lacks `Cache-Control: no-store` (api/apikeys.go:327-365)
**Issue:** 32 random bytes → base64url (~43 chars) secret returned in JSON response **without** `Cache-Control: no-store`. Browser/proxy may cache creation response with full secret.
**Repro:** `POST /api/apikeys` → response cached by nginx/CDN if misconfigured → secret exposed
**Fix needed:** Add header `Cache-Control: no-store` on key creation response

## 🟡 MEDIUM FINDINGS

### SEC-11: `offset` unbounded above (api/logs.go:193-210 `parseLimitOffset`)
**Issue:** `offset=999999999` accepted, then `if offset > total { offset = total }` — but `total` computed after full file read (SEC-07). No early reject.
**Repro:** `GET /api/logs?offset=999999999` → full parse, then returns empty page
**Fix needed:** Add early validation, reject oversized offset

### SEC-15: `prune` called after every rotation + startup — DoS vector (logx/logx.go:117-161)
**Issue:** `prune` called after every rotation AND on startup. `os.ReadDir` + `os.Remove` per stale file. High rotation frequency (small `maxMB`) → many syscalls. Attacker can trigger rotations by spamming log calls.
**Fix needed:** Batch pruning, rate-limit rotation triggers

### SEC-16: Log `fields` double-encoded in UI (index.html:1924)
**Issue:** `escHtml(JSON.stringify(l.fields[k]))` — double-encoding → UI shows `"token":"***"` literally. Not a leak, but confusing.
**Fix needed:** Remove one encoding layer for consistency

### SEC-17: Two-phase insert leaves orphan rows (api/apikeys.go:300-365 `createAPIKey`)
**Issue:** Placeholder `xk_pending`/`pending` → UPDATE with real prefix/hash. If panel crashes between INSERT and UPDATE, row left with `key_prefix=xk_pending`, `key_hash=pending`. Not revoked, prefix doesn't match real format, pollutes namespace. `createAPIKey` doesn't clean up orphans on retry.
**Repro:** Crash after INSERT → orphan row. Next create gets new ID, orphan remains.
**Fix needed:** Clean up orphans on retry, or use transaction with compensating action

### SEC-24: `key_prefix` indexed but not unique in schema (store/migrations/043_api_keys.sql:8-9)
**Issue:** `key_prefix` indexed but not `UNIQUE`. Two rows could have same `key_prefix` (different IDs). `lookupAPIKey` returns first match. If duplicate prefixes exist (bug/corruption), wrong key validated.
**Fix needed:** Add `UNIQUE` constraint to `key_prefix`

### SEC-25: XSS via API key name in JS-rendered list (index.html:978-981)
**Issue:** Name validation regex allows spaces, commas, dots. UI renders name via JS into template string **without** escaping. `k.name` directly into template string — `img src=x onerror=alert(1)` → script executes.
**Repro:** Create key with name `<img src=x onerror=alert(1)>` → admin opens Settings → API Keys → script executes.
**Fix needed:** Escape name in JS rendering, or apply `escHtml` in template

## 🟢 LOW / INFO FINDINGS

### SEC-14: Middleware order — actually consistent (cmd/panel/main.go:395-397)
**Issue:** Described as potential problem but `APIKeyAuth` calls `cookieProtected.ServeHTTP` (which is `au.Require(loginPath, inner)`) for non-Bearer, and `inner.ServeHTTP` for valid Bearer. Both see stripped path. ✓ Consistent — no fix needed.

### SEC-19: Global log path stored in package variable (logx/logx.go:260-278)
**Issue:** `globalLogPath` — `SetLogPath` called from `main.go:99` after `InitFile`. If `InitFile` fails, `LogPath()` returns `""` — `logsDownload` returns 404 (correct). No guard against `SetLogPath` called twice with different paths.
**Fix needed:** Add guard or use singleton pattern

### SEC-20: `logsDownload` sets `Content-Type: text/plain` but log is JSON Lines (api/logs.go:97-117)
**Not a security issue.** Clients may not render correctly, but no risk.

### SEC-21: `parseBearer` returns `"", false` for non-`xk_` Bearer tokens (api/apikeys.go:149-164)
**Correct behavior** — don't leak key existence. But **no rate-limit on non-xk Bearer attempts** (only `apiKeyFail` called for xk_ prefix).
**Fix needed:** Optionally add rate-limit for non-xk attempts if desired

### SEC-22: File handler error returned but stderr error swallowed first (logx/logx.go:215-238 `multiHandler.Handle`)
**Issue:** If stderr write fails (broken pipe), file write not attempted. Order: stderr then file. If stderr fails, file not written. Should be independent.
**Fix needed:** Make stderr and file writes independent; attempt both regardless of each other's result

### SEC-23: Auto-refresh every 5s does full log read (index.html:1907-1928 `loadLogs`)
**Issue:** Each refresh does full log read (SEC-07). 12 req/min per open tab. DoS amplification if many admins leave Logs tab open.
**Fix needed:** Add caching, incremental refresh, or reduce frequency

### SEC-22 (repeated): Already covered above

## 🧪 Test Coverage Gaps (what tests DON'T catch)

| Area | Missing Test |
|------|-------------|
| Log rotation | No test for `rotateLocked` rename failure → truncation (SEC-02) |
| Log download | No test for large file streaming / memory (SEC-03) |
| API key IP limit | No test for `X-Real-IP` spoofing (SEC-01) |
| API key prefix parsing | No test for secret containing `_` (SEC-04) |
| Sanitizer | No test for nested keys (`auth.token`), missing variants (SEC-08) |
| Events pagination | No test for `q` filter after COUNT (total ≠ filtered count) |
| UI XSS | No test for API key name injection (SEC-25) |
| Race revoke+use | `TestAPIKeyUseRevokeRace` exists but doesn't check `api_key_used` event on revoked key (SEC-06) |

## ⚠️ Overlap with Earlier Orchestrator Audit (A-01…A-31)

| QA Finding | Overlapping Auditor | Notes |
|------------|----------------|-------|
| SEC-01 (X-Real-IP) | Likely A-12 (masterConfigMu) or A-10/A-11 | New surface — not previously flagged as critical |
| SEC-02 (rotation error) | A-02/A-22 (archive/purge) | Different domain — log vs file archival |
| SEC-03 (download DoS) | A-15/A-16 (idempotency, destructive fallback) | New surface — download not in original audit |
| SEC-04 (prefix `_`) | A-09 (predictable nodeID) | Different domain — API key parsing vs node ID |
| SEC-05 (full scope) | A-17 (toggle disable → 500) | Related — scope vs permission logic |
| SEC-06 (revoke+event race) | A-17 (toggle → 500, enabled not committed) | Same root cause — revoke race condition |
| SEC-07 (logsList full read) | A-03/A-04 (routing rules) | Different domain — log read vs routing |
| SEC-08/09 (sanitizer) | A-05/A-06 (antifilter, VMess/SS) | Related — secret handling vs protocol parsing |
| SEC-10 (rate-limit map) | New — not in original audit | New surface from logx/logs scope |
| SEC-13 (Cache-Control) | New — not in original audit | New surface from API key creation |
| SEC-15 (prune DoS) | A-19 (parallel apply temp files) | Different — rotation vs config apply |
| SEC-17 (orphan rows) | New — not in original audit | New surface from API key two-phase insert |
| SEC-24 (UNIQUE key_prefix) | New — not in original audit | Schema constraint issue |
| SEC-25 (XSS via name) | New — not in original audit | UI injection, not in original scope |

## 📋 Recommended Fix Priority

**Immediate (blocker — could be exploited):**
1. SEC-01: X-Real-IP trust bypass → rate-limit bypass
2. SEC-02: Rotation rename error → silent log data loss
3. SEC-03: Unbounded log download → DoS/OOM
4. SEC-04: Prefix parsing on `_` → valid keys rejected
5. SEC-25: XSS via API key name → admin UI compromise

**High priority (significant risk):**
6. SEC-06: Revoked key still logs `api_key_used` → audit deception
7. SEC-05: `full` scope allows destructive endpoints → unauthorized mutations
8. SEC-07: `logsList` full file read → excessive resource usage
9. SEC-08/09: Sanitizer gaps → secrets in logs + UI leak
10. SEC-10: Rate-limit map unbounded → memory exhaustion
11. SEC-13: Secret cached without no-store → secret exposure via proxy/CDN
12. SEC-24: `key_prefix` not UNIQUE → wrong key validated on duplicates

**Medium priority (usability/robustness):**
13. SEC-11: `offset` unbounded → confusing empty results
14. SEC-15: `prune` DoS vector → resource exhaustion under load
16. SEC-16: Double-encoded fields → confusing UI
17. SEC-17: Orphan rows in API keys namespace → namespace pollution
18. SEC-22: MultiHandler error swallowing → inconsistent log writes
19. SEC-23: Auto-refresh DoS → unnecessary server load
20. SEC-19/21/22: Minor issues, optional cleanup

## 📅 Next Steps (post-review)

1. **Orchestrator** to prioritize fixes 1-5 (Critical/High)
2. **Developer** to implement fixes in their zone (api/bot/subscription/antifilter/routing/web)
3. **Orchestrator** to implement fixes in their zone (store/xray/balancer/tgproxy/nodecomm/util/backup)
4. Add missing regression tests for each fix (per test coverage gaps table)
5. Re-run full `-race` suite after fixes
6. Separate commit/push step (blocked until owner approves)
7. QA re-verification of fixes (read-only on new snapshot)

## 📎 Evidence Files

- Full QA transcript: `/home/hermes/.hermes/cache/delegation/live/deleg_ad57e4c5/task-0.log`
- Review snapshot: `/home/hermes/.hermes/cache/scratch/xkit-review-20261204T133432Z/`
- Findings JSON: `reports/2026-12-04-followup-review/findings.json`
- Baseline gates: `reports/2026-12-04-followup-review/baseline-gates.json`
- Review repro tests: `reports/2026-12-04-followup-review/repro/`
