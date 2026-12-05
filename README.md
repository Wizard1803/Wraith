# Wraith — OWASP API Security Testing CLI

> **Authorized Use Disclaimer:** Wraith is built strictly for educational security research and authorized testing against systems you own or have explicit written permission to assess (such as local training environments like MockBank and OWASP Juice Shop). Never run automated security tools against third-party systems without authorization.

Wraith is a focused Python CLI framework designed to audit four categories of the **OWASP API Security Top 10 (2023)**:

- **API9 — Endpoint Version Discovery (`--fuzz`)**: Detects API version segments in a target path and concurrently checks candidate routes (`v1`, `v2`, `dev`, `internal`, etc.), classifying status codes without automatically following redirects.
- **API1 — Broken Object Level Authorization (`--bola`)**: Performs differential `GET` comparison using two user tokens (`bob` baseline vs. `alice` test) to verify whether another user's resource is returned.
- **API3 — Broken Object Property Level Authorization (`--bopla`)**: Tests write endpoints (`POST`) for unexpected property binding using typed fields, verifying via the `POST` body, a follow-up `GET`, or flagging unverified cases for manual review.
- **API8 — Security Header Misconfiguration (`--misconfig`)**: Passively inspects HTTP headers captured during `--fuzz` (never sends standalone requests) against a scoped API security header checklist.

---

## Project Structure

```text
wraith/
├── main.py                        # CLI entry point and module orchestration
├── wraith.yaml                    # Target, token, and optional override config
├── requirements.txt               # Python dependencies
├── config/
│   └── loader.py                  # YAML parsing and input validation
├── fuzzer/
│   └── endpoint_fuzzer.py         # API9 async route fuzzer
├── exploits/
│   ├── bola.py                    # API1 response-comparison check
│   ├── bopla.py                   # API3 mass-assignment check
│   └── misconfig.py               # API8 passive header analyzer
├── reporting/
│   └── reporter.py                # Rich terminal output + JSON/Markdown export
└── wordlists/
    └── version_patterns.txt       # Default route version wordlist
```

---

## Local Setup

1. Create and activate a virtual environment (recommended):
   ```bash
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

3. Copy `wraith.example.yaml` to `wraith.yaml` and populate your local lab URL and test user tokens (`wraith.yaml` is gitignored so local tokens stay uncommitted):
   ```bash
   cp wraith.example.yaml wraith.yaml
   ```

---

## Usage

Show CLI options:
```bash
python main.py --help
```

Run individual modules:
```bash
python main.py --fuzz --config wraith.yaml
python main.py --fuzz --misconfig --config wraith.yaml
python main.py --bola --config wraith.yaml
python main.py --bopla --config wraith.yaml
```

Run all modules and export a report (`wraith_report.json` or `wraith_report.md`):
```bash
python main.py --all --config wraith.yaml --output json
python main.py --all --config wraith.yaml --output markdown
```

> **Note:** `--misconfig` requires `--fuzz` or `--all` because it inspects headers captured during endpoint discovery.

---

## Configuration (`wraith.yaml`)

Required fields:
- `target`: Base API URL (must include `http://` or `https://` and host).
- `tokens.alice`: Secondary/test user token.
- `tokens.bob`: Baseline resource owner token.

Optional overrides:
- `wordlist`: Path to a custom version pattern file.
- `version_segment`: Explicit segment to mutate if regex auto-detection finds none.
- `bola_target`: Dedicated endpoint URL for BOLA testing (defaults to `target`).
- `bola_method`: HTTP method for BOLA checks (`GET` by default; set `POST` for body-based routes).
- `bola_payload`: Optional JSON request body for `POST` BOLA routes (e.g. `account_id`, `amount`).
- `bopla_target`: Dedicated write endpoint URL for BOPLA testing (defaults to `target`).
- `bopla_verify_url`: Separate `GET` endpoint to verify persisted user state (defaults to `bopla_target`).
- `bopla_payloads`: Custom list/mapping of field names or path to a payload file.
- `bopla_base_payload`: Dictionary of baseline JSON fields required by the target write route.

### Note on Confirmed vs. Potential BOLA
- **Confirmed (`HIGH`):** Alice receives a `2xx` response whose parsed body matches Bob's baseline identically (typical on read endpoints like `/rest/basket/{id}`).
- **Potential (`MEDIUM`):** Alice receives a `2xx` response, *but* the body differs from Bob's baseline — which happens on **stateful write routes** (e.g. a transfer endpoint returning a decrementing `remaining_balance`) or endpoints with dynamic fields like timestamps/request IDs. Both `Bob` and `Alice` response previews are printed in the terminal table (and full bodies are saved under `baseline_response` / `test_response` in `--output json`) so you can verify immediately without guessing or false positives.

---

## Verification & Deployment

Compile-check all Python files:
```bash
python -B -m py_compile main.py config/loader.py fuzzer/endpoint_fuzzer.py exploits/bola.py exploits/bopla.py exploits/misconfig.py reporting/reporter.py
```

Wraith is a standalone local CLI tool and requires no server deployment — package or run directly from a virtual environment with `python main.py`.
