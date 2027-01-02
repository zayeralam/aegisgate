# Contributing to CiphraGate

Thank you for contributing to **CiphraGate**!

## Development Setup
- **Node.js 24+** (uses native TypeScript stripping and `node:sqlite`, zero `npm install` needed)
- **Python 3.10+** (for `python-sdk/`)
- **Rust 2024 Edition** (for `rust-scanner/`)

## Running Tests Before Opening a PR
```bash
# Node.js gateway & security regression suite
npm test

# Python SDK unit tests
cd python-sdk && python -m unittest discover -s tests -v

# Rust scanner tests
cd rust-scanner && cargo test
```

## Security Contributions
- Every security fix **must** include a regression test in `tests/security.test.ts` or `tests/hardening.test.ts`.
- Never weaken SSRF, CSRF, CSP, or authentication checks to make tests pass.
- Report private vulnerabilities via [SECURITY.md](./SECURITY.md) rather than public issues.
