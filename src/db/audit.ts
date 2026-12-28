import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';

export interface AuditLogInput {
  orgId: string;
  actorType: 'user' | 'api_key' | 'system';
  actorId: string;
  eventType: 'gateway.inspect' | 'policy.update' | 'apikey.create' | 'apikey.revoke' | 'auth.login' | 'auth.login_failed' | 'auth.logout' | 'audit.verify';
  action: string;
  decision: 'allow' | 'redact' | 'block' | 'info';
  riskScore: number;
  findings: unknown[];
  metadata: Record<string, unknown>;
}

export interface AuditLogRow {
  seq: number;
  id: string;
  org_id: string;
  actor_type: string;
  actor_id: string;
  event_type: string;
  action: string;
  decision: string;
  risk_score: number;
  findings_json: string;
  metadata_json: string;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface AuditVerificationResult {
  valid: boolean;
  totalEntries: number;
  brokenAtSeq: number | null;
  reason: string | null;
  headHash: string;
}

function computeEntryHash(
  prevHash: string,
  row: {
    id: string;
    org_id: string;
    actor_type: string;
    actor_id: string;
    event_type: string;
    action: string;
    decision: string;
    risk_score: number;
    findings_json: string;
    metadata_json: string;
    created_at: string;
  }
): string {
  const canonical = JSON.stringify([
    prevHash,
    row.id,
    row.org_id,
    row.actor_type,
    row.actor_id,
    row.event_type,
    row.action,
    row.decision,
    row.risk_score,
    row.findings_json,
    row.metadata_json,
    row.created_at,
  ]);
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function appendAuditLog(db: DatabaseSync, input: AuditLogInput): { id: string; entryHash: string } {
  const id = crypto.randomUUID();
  const createdAt = new Date().toISOString();
  const findingsJson = JSON.stringify(input.findings);
  const metadataJson = JSON.stringify(input.metadata);

  db.exec('BEGIN IMMEDIATE');
  try {
    const last = db
      .prepare('SELECT entry_hash FROM audit_logs WHERE org_id = ? ORDER BY seq DESC LIMIT 1')
      .get(input.orgId) as { entry_hash: string } | undefined;

    const prevHash = last ? last.entry_hash : 'GENESIS';
    const entryHash = computeEntryHash(prevHash, {
      id,
      org_id: input.orgId,
      actor_type: input.actorType,
      actor_id: input.actorId,
      event_type: input.eventType,
      action: input.action,
      decision: input.decision,
      risk_score: input.riskScore,
      findings_json: findingsJson,
      metadata_json: metadataJson,
      created_at: createdAt,
    });

    db.prepare(
      `INSERT INTO audit_logs
       (id, org_id, actor_type, actor_id, event_type, action, decision, risk_score, findings_json, metadata_json, prev_hash, entry_hash, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      id,
      input.orgId,
      input.actorType,
      input.actorId,
      input.eventType,
      input.action,
      input.decision,
      input.riskScore,
      findingsJson,
      metadataJson,
      prevHash,
      entryHash,
      createdAt
    );

    db.exec('COMMIT');
    return { id, entryHash };
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function verifyAuditChain(db: DatabaseSync, orgId: string): AuditVerificationResult {
  const rows = db
    .prepare('SELECT * FROM audit_logs WHERE org_id = ? ORDER BY seq ASC')
    .all(orgId) as unknown as AuditLogRow[];

  let expectedPrev = 'GENESIS';
  for (const row of rows) {
    if (row.prev_hash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: row.seq,
        reason: `Chain link mismatch at seq ${row.seq}: expected prev_hash ${expectedPrev.slice(0, 12)}..., found ${row.prev_hash.slice(0, 12)}...`,
        headHash: expectedPrev,
      };
    }
    const recomputed = computeEntryHash(expectedPrev, row);
    if (recomputed !== row.entry_hash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: row.seq,
        reason: `Payload hash mismatch (tampering detected) at seq ${row.seq}`,
        headHash: expectedPrev,
      };
    }
    expectedPrev = row.entry_hash;
  }

  return {
    valid: true,
    totalEntries: rows.length,
    brokenAtSeq: null,
    reason: null,
    headHash: expectedPrev,
  };
}
