# Building Tamper-Evident SHA-256 Audit Logs & Signed Checkpoints for AI Agents

When compliance auditors (SOC 2, HIPAA, EU AI Act) ask *"How do you know nobody altered your AI gateway logs?"*, standard `console.log` or mutable SQL rows fail immediately.

## 1. Per-Organization Hash Chaining
Each audit entry computes:

```
entry_hash = SHA256(JSON.stringify([
  prev_hash, id, org_id, actor_type, actor_id,
  event_type, action, decision, risk_score,
  findings_json, metadata_json, created_at
]))
```

Inside a serialized `BEGIN IMMEDIATE` SQLite transaction, the writer reads the latest `entry_hash` for that `org_id` (or `'GENESIS'` if empty), computes the new `entry_hash`, and inserts the row. Any later `UPDATE` or `DELETE` of a historical row breaks the `prev_hash` link or payload hash during verification.

## 2. The Privileged-DBA Limitation
A local hash chain alone **does not** protect against an attacker or privileged DBA who has full write access to the database: they can delete the entire `audit_logs` table and recompute a brand-new valid chain from `'GENESIS'`.

## 3. Signed Checkpoints + External Anchoring
To detect full-history rewrites, periodically sign a checkpoint over `[org_id, seq_through, total_entries, head_hash, created_at]` using an HMAC-SHA256 secret (`CIPHRA_AUDIT_SIGNING_SECRET`) or asymmetric key kept outside the database, and anchor that checkpoint to external append-only storage (e.g., WORM S3 Object Lock or `CIPHRA_CHECKPOINT_ANCHOR_PATH`).

During verification:
1. Check sequence monotonicity (`seq` strictly increasing).
2. Recompute every `entry_hash` from `'GENESIS'`.
3. Verify the latest signed checkpoint's HMAC signature with `crypto.timingSafeEqual` and confirm `seq_through` matches the live table's `entry_hash`.

---

*Reference implementation: [src/db/audit.ts](../src/db/audit.ts) and [tests/hardening.test.ts](../tests/hardening.test.ts) in CiphraGate.*
