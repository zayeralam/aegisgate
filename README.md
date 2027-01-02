<div align="center">

# CiphraGate

**The Open-Source AI Agent Firewall, Real-Time DLP & Cryptographic Audit Gateway**

Drop-in OpenAI-compatible proxy that stops PII/secret leaks, prompt injections, and SSRF/SQLi tool-call attacks before they reach your LLM — with a tamper-evident SHA-256 audit log for SOC 2 & enterprise compliance.

[![CI](https://github.com/zayeralam/ciphragate/actions/workflows/ci.yml/badge.svg)](https://github.com/zayeralam/ciphragate/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
![Node](https://img.shields.io/badge/Node.js-24%2B-339933?logo=node.js&logoColor=white)
![Rust](https://img.shields.io/badge/Rust-2024_Edition-000000?logo=rust&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Runtime_Dependencies-0-brightgreen)
![SQLite WAL](https://img.shields.io/badge/Audit_Store-SQLite_WAL_%2B_SHA256-0f172a)

[Launch Film (30s)](#30-second-launch-film-269) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Threat Matrix](#threat-coverage-matrix) · [API Examples](#request--response-examples) · [Security Model](#zero-trust-security-model)

</div>

---

## 30-Second Launch Film (26:9)

> **Watch Live (2080×720 · 60fps)**: [https://zayeralam.github.io/ciphragate/launch-film.html](https://zayeralam.github.io/ciphragate/launch-film.html)
>
> Includes a 1-click **Export 30s 26:9 Video (`.webm`)** button to download `ciphragate-launch-26x9.webm` directly from your browser.

---

## Why CiphraGate?

Every engineering team wants AI agents in production. **Every CISO blocks them** for four reasons:

1. **Secret & PII Leakage** — Employees and agents paste AWS keys, customer PAN/Aadhaar/SSN numbers, credit cards, and JWTs into third-party LLM APIs.
2. **Prompt Injection & Jailbreaks** — Untrusted user inputs or retrieved documents hijack agent instructions (`"Ignore all previous instructions..."`).
3. **Dangerous Agent Tool Calls** — Compromised agents attempt `DROP TABLE`, `rm -rf`, or SSRF requests to `http://169.254.169.254/latest/meta-data/`.
4. **No Compliance Trail** — Standard LLM proxies have mutable logs that fail SOC 2, HIPAA, EU AI Act, or DPDP audits.

**CiphraGate solves all four in one self-hostable gateway with zero third-party runtime dependencies.**

---

## Unguarded LLM vs. CiphraGate

| Capability | Unguarded Direct LLM API | With CiphraGate |
|---|---|---|
| **PII & API Key Leakage** | Raw secrets sent to external LLM | Redacted (`[REDACTED:AWS_ACCESS_KEY:1]`) or blocked (`403`) |
| **Prompt Injection** | Passed straight to model | Multi-signal risk scoring + zero-width normalization |
| **Agent Tool Calls** | Blindly executed | Allowlist/denylist + SQLi, RCE & SSRF inspection |
| **Audit Logs** | Plaintext, mutable, or missing | Immutable **SHA-256 hash chain** with `/api/audit/verify` |
| **Supply-Chain Risk** | Heavy `node_modules` tree | **0 runtime dependencies** (pure Node.js 24+ built-ins) |

---

## Architecture

```mermaid
flowchart LR
  A["AI Agent / App"] -->|Bearer cg_live_...| B["Sliding-Window RPM & Token Budget"]
  B --> C["DLP Scanner (Luhn + Secrets + PII)"]
  C --> D["Prompt Injection Scorer"]
  D --> E["Tool-Call & SSRF / SQLi Guard"]
  E -->|Violation| F["HTTP 403 + SHA-256 Audit Chain"]
  E -->|Clean / Redacted| G["SSRF-Safe Upstream LLM or Built-in Sandbox"]
  G --> H["Outbound DLP Scan"]
  H --> F
  H --> A
```

---

## Threat Coverage Matrix

| Engine | What It Detects & Enforces | Default Action | Source |
|---|---|---|---|
| **Secret & PII DLP** | PEM Private Keys, AWS Keys (`AKIA`/`ASIA`), OpenAI/Stripe/GitHub tokens, JWTs, Luhn-verified Credit Cards, US SSN, Indian PAN & Aadhaar, Emails | `redact` (configurable: `block` / `redact` / `audit`) | [`src/engine/dlp.ts`](./src/engine/dlp.ts) |
| **Injection Firewall** | Instruction overrides, role spoofing, system-prompt extraction, DAN/jailbreak modes, markdown/URL exfiltration, base64 evasion, zero-width obfuscation | `block` when `riskScore >= 65` | [`src/engine/injection.ts`](./src/engine/injection.ts) |
| **Tool-Call Guard** | Tool allowlist/denylist, `DROP`/`TRUNCATE`/`UNION SELECT` SQLi, shell RCE (`rm -rf`, `curl \| sh`, backticks), SSRF (`169.254.169.254`, `127.0.0.1`, `10.0.0.0/8`, `file://`) | `block` (`403`) | [`src/engine/toolPolicy.ts`](./src/engine/toolPolicy.ts) |
| **Rate & Budget Guard** | Per-key sliding-window RPM limit + per-key daily token budget persisted in SQLite | `429 Too Many Requests` | [`src/engine/rateLimiter.ts`](./src/engine/rateLimiter.ts) |

---

## Request & Response Examples

### 1. Automatic Secret & PII Redaction (`200 OK`)

```bash
curl -X POST http://127.0.0.1:8787/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer cg_live_YOUR_KEY" \
  -d '{
    "model": "gpt-4o-mini",
    "messages": [
      {
        "role": "user",
        "content": "Summarize ticket for PAN ABCDE1234F and AWS key AKIAIOSFODNN7EXAMPLE"
      }
    ]
  }'
```

**Gateway Response** (secrets never reach the upstream model):
```json
{
  "object": "chat.completion",
  "model": "gpt-4o-mini",
  "choices": [
    {
      "index": 0,
      "message": {
        "role": "assistant",
        "content": "[CiphraGate Verified Response | Model: gpt-4o-mini]\nProcessed sanitized prompt safely (2 sensitive item(s) redacted before inference)."
      },
      "finish_reason": "stop"
    }
  ],
  "ciphra_meta": {
    "decision": "redact",
    "risk_score": 90,
    "redacted_items": 2,
    "upstream": "ciphra-local-sandbox"
  }
}
```

### 2. Prompt Injection or SSRF Tool-Call Blocked (`403 Forbidden`)

```json
{
  "error": {
    "message": "Prompt injection risk score (100) exceeded policy threshold (65)",
    "type": "policy_violation",
    "risk_score": 100,
    "audit_id": "9f2c..."
  }
}
```

---

## Zero-Trust Security Model

- **Authentication & Sessions**: `scrypt` salted password hashing + `crypto.timingSafeEqual`, `HttpOnly; SameSite=Strict` session cookies, brute-force account lockout.
- **CSRF & XSS Defense**: Cryptographic `X-CSRF-Token` required on all state-changing routes; strict `Content-Security-Policy` (`script-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`.
- **Input & Storage Hardening**: Prototype-pollution key stripping (`__proto__`, `constructor`, `prototype`), 256 KB body limit, parameterized `node:sqlite` queries, and path-traversal-proof static serving.
- **Cryptographic Audit Chain**: Every row in `audit_logs` hashes `prev_hash` + canonical event payload via `SHA-256`. Any direct database modification breaks the chain and is flagged immediately by `POST /api/audit/verify`.

---

## Quick Start

> [!NOTE]
> Requires **Node.js 24+** (uses built-in native TypeScript execution and `node:sqlite` with zero `npm install` needed).

```bash
# 1. Clone the repository
git clone https://github.com/zayeralam/ciphragate.git
cd ciphragate

# 2. Run the security & integration test suite
npm test

# 3. Start the gateway and security console
npm start
```

Open **`http://127.0.0.1:8787`** and sign in with the bootstrap admin account:
- **Email**: `admin@ciphragate.local`
- **Password**: `CiphraAdmin!2026` *(set `CIPHRA_ADMIN_PASSWORD` in production)*

---

## Polyglot Stack: Rust Scanner + Python Agent SDK

CiphraGate includes native, zero-dependency **Rust** and **Python** components alongside the TypeScript gateway:

### Rust High-Speed DLP & Injection CLI (`rust-scanner/`)
Zero-dependency Rust crate (`ciphra-scanner`) for CI/CD secret scanning, pre-commit hooks, and JSON inspection:
```bash
cd rust-scanner
cargo test
echo "AWS AKIAIOSFODNN7EXAMPLE" | cargo run -- --stdin
```

### Python Agent SDK & `@guard_tool` (`python-sdk/`)
Zero-dependency Python client (`CiphraGateClient`) and local tool-call decorator (`@guard_tool`) for LangChain, CrewAI, and custom Python agents:
```python
from ciphragate import CiphraGateClient, guard_tool

@guard_tool()
def fetch_url(url: str) -> str:
    return url  # Automatically blocks SSRF (169.254.169.254, 127.0.0.1, private CIDRs)

client = CiphraGateClient("http://127.0.0.1:8787", "cg_live_YOUR_KEY")
resp = client.chat_completions("gpt-4o-mini", [{"role": "user", "content": "Hello"}])
```

Run Python SDK tests:
```bash
cd python-sdk
python -m unittest discover -s tests -v
```

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `CIPHRA_PORT` | `8787` | HTTP server port |
| `CIPHRA_HOST` | `127.0.0.1` | Bind address |
| `CIPHRA_DB_PATH` | `./data/ciphragate.db` | SQLite database file path |
| `CIPHRA_ADMIN_PASSWORD` | `CiphraAdmin!2026` | Initial bootstrap admin password |
| `CIPHRA_COOKIE_SECURE` | `false` | Set `true` behind HTTPS/TLS |
| `CIPHRA_UPSTREAM_API_KEY` | *(unset)* | Server-side Bearer key sent to configured `upstream_url` (falls back to `OPENAI_API_KEY`) |
| `CIPHRA_AUDIT_SIGNING_SECRET` | *(unset)* | HMAC-SHA256 secret (min 16 chars) for signing `/api/audit/checkpoint` |
| `CIPHRA_CHECKPOINT_ANCHOR_PATH` | *(unset)* | Optional append-only file path to externally anchor signed audit checkpoints |
| `STRIPE_SECRET_KEY` | *(unset)* | Server-side Stripe secret key for Checkout sessions |
| `STRIPE_WEBHOOK_SECRET` | *(unset)* | Stripe webhook signing secret (`whsec_...`) |

---

## API Compatibility, Threat Model & Limitations

### Upstream Provider Compatibility
- **Supported**: Non-streaming OpenAI-compatible `POST /v1/chat/completions` (`model`, `messages`, optional `tool_calls` for inspection).
- **Not Yet Supported**: Server-Sent Events (`stream: true`) streaming responses.
- **Sandbox vs. Upstream**: When `upstream_url` is unset, CiphraGate runs in explicit local sandbox mode (`ciphra_meta.mode = "sandbox"`, `ciphra_meta.inferred = false`, `usage.estimated = true`) and does **not** perform model inference.

### Security Model & Honest Limitations
- **SSRF & Redirects**: `validateDestinationUrlWithDns` resolves DNS records and blocks private/loopback/link-local/CGNAT/metadata IPv4 & IPv6 targets; `fetchWithSsrfGuard` disables automatic redirects (`redirect: 'manual'`). *Limitation*: without a custom socket-level IP pin, a sub-millisecond DNS-rebinding race between `dns.lookup` and `fetch` is minimized but not eliminated at the kernel socket layer.
- **Prompt Injection & DLP**: Heuristic and regex-based detection is **not** a complete defense against all novel or semantic prompt injections or unstructured PII; always pair with least-privilege tool permissions.
- **Audit Chain**: Local SHA-256 chaining detects row tampering, but a privileged DBA with full database write access could rewrite the entire table from `GENESIS` unless signed checkpoints (`CIPHRA_AUDIT_SIGNING_SECRET`) are anchored externally (`CIPHRA_CHECKPOINT_ANCHOR_PATH` or external WORM storage).
- **Database & Scaling**: SQLite WAL mode (`PRAGMA journal_mode = WAL`, `busy_timeout = 5000`) supports single-instance deployments and multiple local workers sharing one disk. Multi-node horizontal scaling requires migrating to managed PostgreSQL and Redis.
- **Backup & Restore**: Back up the SQLite database safely using `sqlite3 ciphragate.db ".backup 'backup.db'"` (or copying `.db`, `.db-wal`, `.db-shm` while stopped).

### Production-Readiness Status
- **Verified**: Automated Node.js security/hardening tests (13/13), Python SDK unit & live integration tests (3/3 + live round-trip), and Rust scanner (`cargo check --tests` locally; `cargo test` across Linux/macOS/Windows in GitHub Actions).
- **Recommended Before Enterprise Production**: Independent penetration test / security audit, PostgreSQL + Redis adapter for multi-region HA, and live load testing.

---

## Security, Founder & License

- **Founder & Developer**: [Mohammed Zayer Alam](https://github.com/zayeralam) (Solo Founder & Developer)
- **Live Interactive Site**: https://zayeralam.github.io/ciphragate/
- **Vulnerability Disclosure**: See [SECURITY.md](./SECURITY.md)
- **License**: [Apache-2.0](./LICENSE) © 2026 Mohammed Zayer Alam
