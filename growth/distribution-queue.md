# CiphraGate Distribution Queue

All external social/forum accounts require founder login/approval before publishing.

| Channel | Rules & Format | Content Ready | Status |
|---|---|---|---|
| **Hacker News (Show HN)** | Title <= 80 chars, no marketing hype, link directly to repo or live sandbox, explain architecture & limitations honestly | **Title**: `Show HN: CiphraGate – Zero-dep AI agent firewall, SSRF guard & SHA-256 audit gateway`<br>**Body**: Built on Node 24 (`node:sqlite`), Rust CLI (`ciphra-scan`), and Python SDK (`@guard_tool`). Enforces DNS-resolving SSRF + `redirect: 'manual'`, Luhn/secret DLP, and HMAC-signed audit checkpoints. Honest limits: non-streaming only, single-node SQLite. Live demo: https://zayeralam.github.io/ciphragate/ | `ready_for_founder_post` |
| **DEV Community / Hashnode** | Long-form technical tutorial, code-first, vendor-neutral | Publish `content/01-ssrf-dns-rebinding-ai-gateways.md` and `content/02-tamper-evident-audit-chains-for-ai.md` with canonical link to GitHub | `ready_for_founder_post` |
| **Reddit (`r/netsec`, `r/LocalLLaMA`)** | No low-effort self-promo; share technical breakdown + reproducible test cases | Post the SSRF/DNS-rebinding breakdown (`content/01-...`) with link to `tests/hardening.test.ts` | `ready_for_founder_post` |
| **X / LinkedIn** | Concise engineering thread + 60s screen recording of Playground blocking SSRF + verifying SHA-256 chain | 4-part thread covering: (1) Why URL regexes fail SSRF, (2) Redirect bypasses, (3) Local vs. signed audit chains, (4) Open-source repo + design partner link | `needs_60s_video_and_post` |
