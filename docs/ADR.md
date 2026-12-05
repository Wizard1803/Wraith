# Wraith — Architecture Decision Records

> Project: Wraith (OWASP API Security Testing CLI)  
> Scope: v1 (API1, API3, API8, API9)  
> Status: Accepted & Implemented

---

# ADR-001: Module Error Handling Strategy

**Status:** Accepted  
**Date:** 2026-08-28

## Decision
If a module fails mid-run, skip that module, inform the user in plain English, and continue with remaining modules.

## Reason
Partial results are better than no results. One bad endpoint or unreachable target should not kill the entire run. Matches how real offensive tools behave in real engagements.

## Consequences
- Each module wrapped in `try/except` in `main.py`
- Expected errors (`ValueError`, `FileNotFoundError`) and network errors (`ConnectionError`) surface plain-English messages — no raw Python exceptions exposed
- `reporter.py` tracks `skipped_modules` alongside findings
- User sees exactly which module was skipped and a human-readable reason

---

# ADR-002: Misconfig Checker — Piggyback on Fuzzer

**Status:** Accepted  
**Date:** 2026-08-28 (Updated 2026-12-05)

## Decision
Misconfig checker inspects headers already fetched by the fuzzer. No standalone HTTP requests. Cannot run without `--fuzz` or `--all`.

## Reason
Same server, same headers. A second standalone scan buys no additional visibility. Coupling misconfig inspection to endpoint discovery avoids duplicate traffic while still capturing headers from `target_url` even if zero zombie routes exist.

## Consequences
- `check_misconfig(response_headers)` receives `{url: headers}` from `fuzz_endpoints()`
- `--misconfig` alone prints a warning and exits
- `fuzz_endpoints()` returns `(findings, response_headers)` (capturing headers for non-404 zombie routes and the live baseline `target_url`)

---

# ADR-003: Fuzzer — URL Parsing (Version Segment Detection)

**Status:** Accepted  
**Date:** 2026-08-28

## Decision
Regex auto-detection on path segments with explicit `version_segment` fallback in `wraith.yaml` (checked first when explicitly provided).

## Reason
Regex handles the common case without requiring source code knowledge. Explicit config fallback handles edge cases where regex fails or a path contains multiple version-like words. Compound segments (like `v3-stable`) and end-of-path versions are deferred to v2.

## Version Patterns Regex Detects
```text
v0, v1, v2, v3, v4, ... (v\d+)
beta, alpha, dev, internal
staging, old, legacy, test
```

## Consequences
- Regex runs on split path segments (`^...$`), never across the full URL
- Explicit `version_segment` in `wraith.yaml` takes priority if configured
- If neither matches -> raise a clear `ValueError` telling the user to specify `version_segment`

---

# ADR-004: Fuzzer — Pattern Wordlist Location

**Status:** Accepted  
**Date:** 2026-08-28

## Decision
Hardcoded defaults inside `endpoint_fuzzer.py` + optional external file override via `wordlist` in `wraith.yaml`.

## Reason
Works out of the box without requiring external wordlists, while staying extensible for engagement-specific patterns (similar to `ffuf` / `gobuster`).

## Consequences
- Fuzzer reads `wordlist` from config if present (resolved relative to CWD or `wraith.yaml`'s folder)
- Missing `wordlist` key -> silently uses built-in defaults
- Specified `wordlist` file missing -> raises `FileNotFoundError`
- `wordlists/version_patterns.txt` ships with the repo

---

# ADR-005: Fuzzer — Response Classification & Express `POST` Fallback

**Status:** Accepted  
**Date:** 2026-08-28 (Updated 2026-12-05)

## Decision
Classify every response by status code, and fall back to `POST` (`json={}`) when `GET` returns `404`:

| Status Code | Meaning | Report? | Severity |
|-------------|---------|---------|---------|
| 200 | Alive, accessible, no auth required | Yes | HIGH |
| 401 | Alive, auth required — endpoint exists, possible bypass target | Yes | HIGH |
| 403 | Alive, authenticated but access denied — possible privilege escalation | Yes | MEDIUM |
| 404 | Dead — route does not exist | No | Skip |
| 500 | Alive but unstable — something executed and crashed | Yes | MEDIUM |
| 301/302 | Alive, redirects elsewhere — flag redirect, do not follow | Yes | LOW-MEDIUM |
| 400 | Alive, bad request — route exists and expects parameters | Yes | LOW |
| 405 | Alive, wrong HTTP method — endpoint exists | Yes | LOW |
| anything else | Unknown — flag with raw status code | Yes | INFO |

## Reason
- `401` proves route existence and flags potential auth bypass targets
- `500` proves the route exists and executed server code
- `404` is the only dead signal; Express returns `404` instead of `405` on `POST`-only routes, so retrying `POST` on `404` catches `POST`-only zombie endpoints (e.g. `POST /api/v1/transfer` -> `400 Missing account_id or amount`)
- `301`/`302` redirects are logged via `Location` header without following automatically

## Consequences
- `404` (after `GET` + `POST`) never appears in findings
- `PUT`/`PATCH`/`DELETE` routes are intentionally not fuzzed in v1 to avoid unintended state mutation

---

# ADR-006: BOLA Engine — Verification Method

**Status:** Accepted  
**Date:** 2026-08-28 (Updated 2026-12-05)

## Decision
Response body comparison between baseline resource owner (`user_b`) and test actor (`user_a`), followed by an unauthenticated check when cross-user access succeeds (`2xx`) to filter out public endpoints.

## How It Works
```text
Step 1 — Legitimate baseline request (user_b)
Send GET/POST using user_b token -> verify 2xx baseline and save body

Step 2 — Cross-user test request (user_a)
Send GET/POST using user_a token -> if 401/403/404, return [] (blocked)

Step 3 — Unauthenticated check (only when Step 2 returns 2xx)
Send request with no Authorization header
If unauth returns 2xx matching baseline -> flag INFO (public or missing auth, not BOLA)

Step 4 — Compare Step 1 vs Step 2
If Step 1 == Step 2 (non-empty) -> Confirmed BOLA (HIGH)
If Step 1 != Step 2 -> Potential BOLA (MEDIUM) with safe user_b/user_a previews attached
```

## Reason
A `200` response alone is not proof (it could be a public catalog route or a generic message). Comparing parsed JSON/text against `user_b`'s baseline and ruling out identical unauthenticated responses eliminates common false positives, while keeping stateful write routes (e.g. changing `remaining_balance`) honest under `Potential`.

## Consequences
- Accepts any two key names under `tokens` in `wraith.yaml`; `--fuzz` and `--bopla` can run with 0 or 1 token
- Supports optional `bola_method` (`GET`/`POST`) and `bola_payload` for body-based routes
- Both raw bodies are stored in JSON export (`baseline_response` / `test_response`) alongside previews in terminal output

---

# ADR-007: BOPLA Fuzzer — Payload & Verification Strategy

**Status:** Accepted  
**Date:** 2026-08-28 (Updated 2026-12-05)

## Decision
Hardcoded typed defaults (`role`, `is_admin`, `balance`, etc.) + optional file/list override (`bopla_payloads`), supporting `POST`/`PUT`/`PATCH` (`bopla_method`), and 3-stage verification: write response check -> follow-up `GET` -> unconfirmed fallback.

## How It Works
```text
Step 1 — Inject candidate property via POST/PUT/PATCH (one property per request)
Step 2 — Check write response JSON recursively:
         - Matches injected value -> Confirmed BOPLA (HIGH)
         - Present with original value -> Filtered/Safe (continue)
Step 3 — Follow-up GET (bopla_verify_url or target) if field omitted from write response:
         - Field matches injected value -> Confirmed BOPLA (HIGH)
         - Field present/unchanged -> Filtered/Safe
Step 4 — Unverified fallback (e.g. GET returns 404/405):
         - Flag Potential BOPLA (MEDIUM) with raw response for manual review
```

## Consequences
- Aborts only on `(401, 404)`; `403` skips the single blocked property and continues testing remaining fields
- Supports `bopla_base_payload` when target endpoints require mandatory fields alongside injected properties

---

# ADR-008: Misconfig Checker — Header Checklist

**Status:** Accepted  
**Date:** 2026-08-28

## Decision

| Header | Missing = Finding? | Wrong Value = Finding? | Severity |
|--------|-------------------|----------------------|---------|
| `Access-Control-Allow-Origin` | No | Yes (`*` wildcard) | CRITICAL |
| `Content-Security-Policy` | Yes | Yes (weak directives) | HIGH |
| `Strict-Transport-Security` | Yes | No | HIGH |
| `X-Frame-Options` | Yes | Yes (`DENY`/`SAMEORIGIN` only) | MEDIUM |
| `X-Content-Type-Options` | Yes | Yes (`nosniff` only) | MEDIUM |
| `Server` | No | Yes (version digits disclosed) | INFO |
| `X-Powered-By` | No | Yes (if present at all) | INFO |

Explicitly dropped for v1: `Referrer-Policy`, `Permissions-Policy`, cookie attributes (`HttpOnly`, `Secure`, `SameSite`), `X-XSS-Protection`, and Cross-Origin isolation headers.

## Consequences
- `INFO` findings are separated from actionable findings in terminal, JSON, and Markdown reports
- Header matching is case-insensitive (`dict` keys normalized to lowercase)

---

# ADR-009: Dual-Mode CLI (`wraith>` Shell + Scriptable Flags)

**Status:** Accepted  
**Date:** 2026-12-05

## Decision
Launch an interactive `wraith> ` command shell when `python main.py` is run without arguments, while keeping flag-based invocations (`python main.py --all --config wraith.yaml --output json`) single-shot and scriptable.

## Consequences
- Supports interactive exploration (`wraith> --fuzz --config wraith.yaml`, `help`, `clear`, `exit`) without breaking automated pipelines
- Keeps interactive session alive on invalid flags or missing `--config`

---

# Decision Summary

| ADR | Decision | Status |
|-----|----------|--------|
| ADR-001 | Skip module on error, plain-English message, continue | Accepted |
| ADR-002 | Misconfig piggybacks on fuzzer (plus live `target_url` headers) | Accepted |
| ADR-003 | Path-segment regex auto-detect + explicit `version_segment` priority | Accepted |
| ADR-004 | Hardcoded defaults + optional external `wordlist` override | Accepted |
| ADR-005 | Status classification table + `GET` -> `POST` fallback on `404` | Accepted |
| ADR-006 | BOLA baseline/test comparison + 3rd unauth filter + `GET`/`POST` support | Accepted |
| ADR-007 | BOPLA typed payloads (`POST`/`PUT`/`PATCH`) + response -> `GET` -> manual review | Accepted |
| ADR-008 | Scoped header checklist with `INFO` tier for banner disclosures | Accepted |
| ADR-009 | Dual-mode CLI: `wraith>` shell on bare invocation + scriptable flags | Accepted |
