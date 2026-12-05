# Wraith

A Python CLI tool built alongside a custom local Express lab (MockBank) to learn how APIs, JWT authorization, HTTP headers, and OWASP API Top 10 flaws work hands-on.

> **Scope & Disclaimer:** Built for local labs and authorized testing only. Never run automated tools against systems you don't own or have permission to test.

---

## Why I Built This

I wrote **Wraith** to understand what manual API testing actually looks like under the hood — working with `Authorization` headers, `Content-Type: application/json` payloads, HTTP status codes, and response body comparisons — and to verify whether my own vulnerable API endpoints behaved the way I expected.

This is a learning project, not a production scanner or a replacement for real tools like Burp `Autorize`, `ffuf`, `Nuclei`, or `Akto`. It has only been tested against my local lab setup so far (with OWASP Juice Shop next), and I plan to keep extending it as I learn more about API security.

---

## What It Checks

- **`--fuzz` (API9 — Improper Inventory Management):** Swaps the version/environment segment in a URL (`v3` -> `v1`, `dev`, `staging`, etc.) using `httpx` + `asyncio`. Falls back from `GET` to `POST` when Express returns `404` on `POST`-only routes, logs `301`/`302` redirects without following them, and skips `404`.
- **`--bola` (API1 — Broken Object Level Authorization):** Compares responses across a baseline user (`user_b`), a test user (`user_a`), and an unauthenticated check (`GET` or `POST`) so public routes downgrade to `INFO` and differing stateful responses show both response previews instead of false positives.
- **`--bopla` (API3 — Broken Object Property Level Authorization):** Sends extra JSON fields (`role`, `is_admin`, `balance`, etc.) via `POST`, `PUT`, or `PATCH`, checking the write response first, falling back to a `GET` check, or marking unverified `2xx` responses for manual review.
- **`--misconfig` (API8 — Security Misconfiguration):** Inspects HTTP headers already fetched by `--fuzz` (never sends standalone requests) for wildcard CORS (`*`), missing/weak `Content-Security-Policy`, missing HSTS, `X-Frame-Options`, `X-Content-Type-Options`, and `Server` / `X-Powered-By` banners (`INFO`).

---

## Project Structure

```text
Wraith/
├── main.py                        # Dual-mode CLI entry point (flags + wraith> shell)
├── wraith.example.yaml            # Config template with placeholder tokens
├── requirements.txt               # Python dependencies
├── LICENSE                        # MIT License
├── .gitignore                     # Ignores wraith.yaml, reports, caches, venvs
├── docs/
│   └── ADR.md                     # Architecture Decision Records (ADR-001 to ADR-009)
├── config/
│   └── loader.py                  # YAML validation and safe JWT claim labeler
├── fuzzer/
│   └── endpoint_fuzzer.py         # API9 async route fuzzer
├── exploits/
│   ├── bola.py                    # API1 cross-user differential check
│   ├── bopla.py                   # API3 mass-assignment check
│   └── misconfig.py               # API8 passive header analyzer
├── reporting/
│   └── reporter.py                # Rich terminal tables + JSON/Markdown export
└── wordlists/
    └── version_patterns.txt       # Default route version wordlist
```

---

## Setup

1. Clone the repo and create a virtual environment (`Python 3.11+` recommended):
   ```bash
   git clone <your-repo-url>
   cd Wraith
   python -m venv .venv

   # Windows PowerShell
   .\.venv\Scripts\Activate.ps1
   # Linux / macOS
   source .venv/bin/activate
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Copy `wraith.example.yaml` to `wraith.yaml` and add your local target URL and test tokens (`wraith.yaml` is gitignored so tokens stay local):
   ```bash
   # Windows PowerShell
   Copy-Item wraith.example.yaml wraith.yaml
   # Linux / macOS
   cp wraith.example.yaml wraith.yaml
   ```

---

## Usage

### Interactive Mode (`wraith>` shell)
Run `python main.py` with no flags:
```text
python main.py
wraith> --all --config wraith.yaml
wraith> --fuzz --misconfig --config wraith.yaml
wraith> help
wraith> exit
```

### Direct CLI Mode
```bash
python main.py --help
python main.py --fuzz --config wraith.yaml
python main.py --fuzz --misconfig --config wraith.yaml
python main.py --bola --config wraith.yaml
python main.py --bopla --config wraith.yaml
```

Export results to `wraith_report.json` or `wraith_report.md`:
```bash
python main.py --all --config wraith.yaml --output json
python main.py --all --config wraith.yaml --output markdown
```

> `--misconfig` requires `--fuzz` or `--all` since it reuses fuzzer response headers.

---

## Configuration (`wraith.yaml`)

Required:
- `target`: Base API URL (with `http://` or `https://` and host).

Optional auth & overrides:
- `tokens`: Any named user tokens (e.g. `user_a`/`user_b` or `alice`/`bob` — first is the test actor, second is the BOLA baseline owner). Optional for unauthenticated `--fuzz`/`--bopla`; two tokens are required for `--bola`.
- `wordlist`: Custom version pattern file (relative to working directory or `wraith.yaml`, or absolute).
- `version_segment`: Explicit segment to mutate if regex doesn't detect one.
- `bola_target`: Dedicated endpoint URL for BOLA checks (defaults to `target`).
- `bola_method`: `GET` (default) or `POST`.
- `bola_payload`: JSON request body for `POST` BOLA routes.
- `bopla_target`: Dedicated write endpoint URL for BOPLA checks (defaults to `target`).
- `bopla_method`: `POST` (default), `PUT`, or `PATCH`.
- `bopla_verify_url`: Separate `GET` URL to verify state changes (defaults to `bopla_target`).
- `bopla_payloads`: Custom list/dict of property names or path to a payload file.
- `bopla_base_payload`: Baseline JSON fields required by the target write endpoint.

### Confirmed vs. Potential BOLA
- **Confirmed (`HIGH`):** Test actor gets a `2xx` response whose parsed JSON/text matches the baseline owner identically (typical on read endpoints like `/rest/basket/{id}`).
- **Potential (`MEDIUM`):** Test actor gets a `2xx` response, *but* the body differs from baseline — common on stateful `POST` routes (e.g. a transfer returning an updated `remaining_balance`) or dynamic timestamps/IDs. Both response previews show in the terminal table and full bodies are written to `wraith_report.json` for manual verification.

---

## Known Limitations (v1)

- **Bearer auth only:** Only sends `Authorization: Bearer <token>` — `X-API-Key` and cookie sessions are not supported yet.
- **Public stateful BOLA edge case:** Unauthenticated checks catch public read routes (`INFO`), while stateful public routes returning changing numbers without auth still flag `Potential` for review.
- **Fuzzer method & segment scope:** Only probes `GET` with `POST` fallback on `404` (skips `PUT`/`PATCH`/`DELETE`), and compound segments like `v3-stable` require manual `version_segment`.
- **BOPLA JSON assumptions:** Assumes JSON bodies and checks exact value matches (`actual == value`), so type/case conversions on the server can hide persisted fields.
- **Misconfig scope:** Checks browser-oriented headers (`CSP`, `X-Frame-Options`) even on pure `application/json` endpoints, and skips cookie attributes (`HttpOnly`, `Secure`, `SameSite`).

---

## What's Next (As I Learn More)

- **OWASP Juice Shop validation:** Test `--bola` against `/rest/basket/{id}` as a second target outside my own lab.
- **JWT checks (API2):** Weak secret checks, `alg=none`, and claim tampering checks.
- **Configurable auth (`X-API-Key` & cookies):** Replace hardcoded `Bearer` headers with optional `auth_header`, `auth_prefix`, and cookie support in `wraith.yaml`.
- **Cleaner BOLA diffing:** Add optional `ignore_fields` for noisy timestamps/request IDs, and check JSON key structure on unauthenticated `2xx` responses so stateful unauth routes don't look like BOLA.
- **Safer method & version discovery:** Read `OPTIONS` (`Allow` header) and leaked OpenAPI/Swagger specs instead of blindly sending `PUT`/`DELETE`, plus regex matching for compound segments like `v3-stable`.
- **Smarter BOPLA matching:** Normalize type/case coercion (e.g. `999999` vs `"999999.00"` or `"admin"` vs `"ADMIN"`) and support form-encoded endpoints alongside JSON.
- **`Content-Type`-aware header & cookie checks:** Downgrade `CSP` / `X-Frame-Options` to `INFO` on pure `application/json` responses, and inspect `Set-Cookie` flags (`HttpOnly`, `Secure`, `SameSite`).

---

## Quick Check & Notes

Syntax check across all modules:
```bash
python -B -m py_compile main.py config/loader.py fuzzer/endpoint_fuzzer.py exploits/bola.py exploits/bopla.py exploits/misconfig.py reporting/reporter.py
```

Design decisions and trade-offs are documented in [docs/ADR.md](docs/ADR.md) (ADR-001 through ADR-009).
