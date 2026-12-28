# AegisGate — Enterprise AI Agent Firewall, DLP & Cryptographic Audit Gateway

**AegisGate** is a production-hardened, OpenAI-compatible AI security gateway and compliance console built for enterprises deploying LLM agents in production.

## Core Security Capabilities
- **Real-Time PII & Secret DLP (`src/engine/dlp.ts`)**: Detects and redacts/blocks AWS Access Keys, OpenAI/Stripe/GitHub tokens, PEM private keys, JWTs, Luhn-validated credit cards, US SSNs, Indian PAN & Aadhaar, and emails.
- **Prompt Injection & Jailbreak Firewall (`src/engine/injection.ts`)**: Normalizes zero-width obfuscation and scores instruction overrides, system-prompt extraction, jailbreaks, and exfiltration attempts.
- **Agent Tool-Call & SSRF Guard (`src/engine/toolPolicy.ts`)**: Enforces tool allowlists/denylists and blocks destructive SQL (`DROP TABLE`), shell RCE patterns, and SSRF targets (`169.254.169.254`, `127.0.0.1`, private CIDRs, `file://`).
- **Tamper-Evident SHA-256 Audit Chain (`src/db/audit.ts`)**: Every inspection, policy change, API key lifecycle event, and login is chained with `SHA-256(prev_hash + canonical_payload)` and verifiable via `/api/audit/verify`.
- **Hardened Auth & API Security (`src/server/security.ts`)**: `scrypt` salted password hashing + `timingSafeEqual`, `HttpOnly; SameSite=Strict` sessions, CSRF token verification, RBAC, brute-force lockout, prototype-pollution stripping, strict CSP, and sliding-window RPM + daily token budgets.

## Quick Start
```bash
npm test
npm start
```
Open `http://127.0.0.1:8787` and sign in with:
- Email: `admin@aegisgate.local`
- Password: `AegisAdmin!2026` (override via `AEGIS_ADMIN_PASSWORD`)
