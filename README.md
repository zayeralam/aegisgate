# AegisGate

[![CI](https://github.com/zayeralam/aegisgate/actions/workflows/ci.yml/badge.svg)](https://github.com/zayeralam/aegisgate/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
![Node](https://img.shields.io/badge/Node.js-24%2B-339933?logo=node.js&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Runtime_Dependencies-0-brightgreen)

**Enterprise AI Agent Firewall, PII/Secret DLP, Tool-Call Policy Enforcer & Tamper-Evident Audit Gateway.**

AegisGate sits between your applications/AI agents and LLM providers as an OpenAI-compatible reverse proxy (`POST /v1/chat/completions`). It inspects every prompt and tool call in real time, redacts or blocks sensitive data, stops prompt injections and SSRF/SQLi tool-call attacks, enforces token/RPM budgets, and records every decision in a cryptographically verifiable SHA-256 hash chain.

---

## Architecture

```mermaid
flowchart LR
  A["AI Agent / App"] -->|Bearer API Key| B["Rate & Token Budget Limiter"]
  B --> C["DLP Scanner (PII & Secrets)"]
  C --> D["Prompt Injection Scorer"]
  D --> E["Tool-Call & SSRF/SQLi Guard"]
  E -->|BLOCK 403| F["SHA-256 Audit Chain"]
  E -->|ALLOW / REDACT| G["SSRF-Safe Upstream LLM or Local Sandbox"]
  G --> F
  G --> A
```

---

## Key Capabilities

- **Real-Time PII & Secret DLP (`src/engine/dlp.ts`)**
  Detects and redacts or blocks PEM private keys, AWS Access Keys (`AKIA...`), OpenAI/Stripe/GitHub tokens, JWTs, Luhn-validated credit cards, US SSNs, Indian PAN & Aadhaar, and email addresses.
- **Prompt Injection & Jailbreak Firewall (`src/engine/injection.ts`)**
  Strips zero-width obfuscation characters and scores instruction overrides, system-prompt extraction, jailbreak modes, and data exfiltration attempts.
- **Agent Tool-Call & SSRF Guard (`src/engine/toolPolicy.ts`)**
  Enforces per-organization tool allowlists/denylists and blocks destructive SQL (`DROP TABLE`, `UNION SELECT`), shell RCE patterns, and SSRF targets (`169.254.169.254`, `127.0.0.1`, private CIDRs, `file://`).
- **Tamper-Evident SHA-256 Audit Chain (`src/db/audit.ts`)**
  Every inspection, policy update, API key lifecycle event, and login is chained with `SHA-256(prev_hash + canonical_payload)` and verifiable via `POST /api/audit/verify` or the console UI.
- **Zero-Trust Security Posture (`src/server/security.ts`)**
  - `scrypt` salted password hashing with `crypto.timingSafeEqual`
  - `HttpOnly; SameSite=Strict` session cookies + `X-CSRF-Token` verification
  - Brute-force login lockout & Role-Based Access Control (`admin`, `security_analyst`, `developer`, `viewer`)
  - Prototype-pollution stripping, strict CSP (`script-src 'self'`), `X-Frame-Options: DENY`, and parameterized SQLite queries (`node:sqlite` WAL mode)
  - Zero third-party runtime dependencies (minimal supply-chain attack surface)

---

## Quick Start

### 1. Run Automated Security & Integration Tests
```bash
npm test
```

### 2. Start the Gateway & Security Console
```bash
npm start
```
Open `http://127.0.0.1:8787` and sign in with the bootstrap admin credentials:
- **Email**: `admin@aegisgate.local`
- **Password**: `AegisAdmin!2026` *(override with `AEGIS_ADMIN_PASSWORD`)*

### 3. Invoke the OpenAI-Compatible Gateway
Create or copy your `ag_live_...` API key from the **API Keys** tab (or terminal output on first boot), then call:

```bash
curl -X POST http://127.0.0.1:8787/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer ag_live_YOUR_KEY_HERE" \
  -d '{
    "model": "gpt-4o-mini",
    "messages": [
      {"role": "user", "content": "Summarize ticket for PAN ABCDE1234F and AWS key AKIAIOSFODNN7EXAMPLE"}
    ]
  }'
```

Under the default `redact` policy, sensitive tokens are replaced with `[REDACTED:TYPE:N]` before inference and logged to the SHA-256 audit chain.

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `AEGIS_PORT` | `8787` | HTTP server port |
| `AEGIS_HOST` | `127.0.0.1` | Bind address |
| `AEGIS_DB_PATH` | `./data/aegisgate.db` | SQLite database file path |
| `AEGIS_ADMIN_PASSWORD` | `AegisAdmin!2026` | Initial bootstrap admin password |
| `AEGIS_COOKIE_SECURE` | `false` | Set `true` behind HTTPS/TLS |

---

## Security & License

- **Vulnerability Disclosure**: See [SECURITY.md](./SECURITY.md)
- **License**: [Apache-2.0](./LICENSE) © 2026 Mohammed Zayer Alam
