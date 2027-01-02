# Why Naive URL Regexes Fail Against SSRF & DNS Rebinding in AI Agent Gateways

When an AI agent is given an `http_fetch` tool or an admin configures an upstream LLM endpoint, a common first attempt at SSRF defense is a hostname regex:

```ts
// Fragile: only inspects the literal string, never DNS or redirects
const UNSAFE = /^(localhost|127\.0\.0\.1|169\.254\.169\.254)$/i;
```

This fails in production for four distinct reasons:

## 1. Alternative IP Representations
Attackers bypass naive string checks with:
- IPv4-mapped IPv6: `http://[::ffff:169.254.169.254]/` or hex `http://[::ffff:a9fe:a9fe]/`
- Unspecified / link-local IPv6: `http://[::]/`, `http://[fe80::1]/`, ULA `http://[fd00::1]/`
- Decimal/octal IPv4: `http://2130706433/` (resolves to `127.0.0.1`)
- CGNAT (`100.64.0.0/10`) and `0.0.0.0/8`

**Fix**: Parse normalized IPs with `net.isIP()` and check integer bitmasks against every reserved CIDR block—and **fail closed** if parsing fails.

## 2. Public Hostnames That Resolve to Private IPs
Domains like `localtest.me` or attacker-controlled `A` records (`metadata.evil.com -> 169.254.169.254`) pass every URL-string regex.

**Fix**: Resolve DNS (`dns.lookup(hostname, { all: true })`) before connecting and reject the request if *any* returned address is private, loopback, link-local, or reserved—or if DNS lookup fails/returns empty.

## 3. HTTP Redirect Bypasses (`301`/`302`/`307`/`308`)
By default, `fetch()` follows redirects automatically. An external URL (`https://evil.com/hook`) can return `302 Found` with `Location: http://169.254.169.254/latest/meta-data/`.

**Fix**: Always pass `redirect: 'manual'` to `fetch()` and either reject `3xx` responses outright or re-run full DNS + CIDR validation on every `Location` hop.

## 4. Residual DNS Rebinding Window
Even with `dns.lookup` before `fetch()`, a sub-millisecond DNS-rebinding race can occur if `fetch()` performs its own OS DNS lookup. True kernel-level mitigation requires pinning the validated IP on a custom socket `connect` hook or routing outbound traffic through an egress proxy with network-namespace firewall rules.

---

*Reference implementation: [src/engine/toolPolicy.ts](../src/engine/toolPolicy.ts) and [tests/hardening.test.ts](../tests/hardening.test.ts) in CiphraGate.*
