import crypto from 'node:crypto';
import fs from 'node:fs';
import type { DatabaseSync } from 'node:sqlite';

export interface AuditLogInput {
  orgId: string;
  actorType: 'user' | 'api_key' | 'system';
  actorId: string;
  eventType:
    | 'gateway.inspect'
    | 'gateway.upstream_error'
    | 'policy.update'
    | 'apikey.create'
    | 'apikey.revoke'
    | 'auth.login'
    | 'auth.login_failed'
    | 'auth.logout'
    | 'audit.verify'
    | 'audit.checkpoint';
  action: string;
  decision: 'allow' | 'redact' | 'block' | 'info' | 'error';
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
  checkpointVerified: boolean | null;
}

export interface AuditCheckpoint {
  id: string;
  org_id: string;
  seq_through: number;
  total_entries: number;
  head_hash: string;
  signature: string;
  created_at: string;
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

function signCheckpointPayload(
  secret: string,
  orgId: string,
  seqThrough: number,
  totalEntries: number,
  headHash: string,
  createdAt: string
): string {
  const payload = JSON.stringify([orgId, seqThrough, totalEntries, headHash, createdAt]);
  return crypto.createHmac('sha256', secret).update(payload).digest('hex');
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

export function createSignedCheckpoint(
  db: DatabaseSync,
  orgId: string,
  signingSecret: string,
  externalAnchorPath?: string
): AuditCheckpoint {
  if (!signingSecret || signingSecret.length < 16) {
    throw Object.assign(new Error('CIPHRA_AUDIT_SIGNING_SECRET (min 16 chars) is required to sign checkpoints'), {
      statusCode: 400,
    });
  }

  const rows = db
    .prepare('SELECT seq, entry_hash FROM audit_logs WHERE org_id = ? ORDER BY seq ASC')
    .all(orgId) as unknown as Array<{ seq: number; entry_hash: string }>;

  const last = rows[rows.length - 1];
  const seqThrough = last ? last.seq : 0;
  const headHash = last ? last.entry_hash : 'GENESIS';
  const totalEntries = rows.length;
  const createdAt = new Date().toISOString();
  const id = crypto.randomUUID();
  const signature = signCheckpointPayload(signingSecret, orgId, seqThrough, totalEntries, headHash, createdAt);

  db.prepare(
    `INSERT INTO audit_checkpoints (id, org_id, seq_through, total_entries, head_hash, signature, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(id, orgId, seqThrough, totalEntries, headHash, signature, createdAt);

  const checkpoint: AuditCheckpoint = {
    id,
    org_id: orgId,
    seq_through: seqThrough,
    total_entries: totalEntries,
    head_hash: headHash,
    signature,
    created_at: createdAt,
  };

  if (externalAnchorPath) {
    fs.appendFileSync(externalAnchorPath, `${JSON.stringify(checkpoint)}\n`, 'utf8');
  }

  return checkpoint;
}

export function verifyAuditChain(
  db: DatabaseSync,
  orgId: string,
  signingSecret?: string
): AuditVerificationResult {
  const rows = db
    .prepare('SELECT * FROM audit_logs WHERE org_id = ? ORDER BY seq ASC')
    .all(orgId) as unknown as AuditLogRow[];

  let expectedPrev = 'GENESIS';
  let prevSeq = 0;

  for (const row of rows) {
    if (row.seq <= prevSeq) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: row.seq,
        reason: `Non-monotonic sequence detected at seq ${row.seq}`,
        headHash: expectedPrev,
        checkpointVerified: null,
      };
    }
    prevSeq = row.seq;

    if (row.prev_hash !== expectedPrev) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: row.seq,
        reason: `Chain link mismatch at seq ${row.seq}: expected prev_hash ${expectedPrev.slice(0, 12)}..., found ${row.prev_hash.slice(0, 12)}...`,
        headHash: expectedPrev,
        checkpointVerified: null,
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
        checkpointVerified: null,
      };
    }
    expectedPrev = row.entry_hash;
  }

  let checkpointVerified: boolean | null = null;
  if (signingSecret) {
    const cp = db
      .prepare('SELECT * FROM audit_checkpoints WHERE org_id = ? ORDER BY created_at DESC LIMIT 1')
      .get(orgId) as AuditCheckpoint | undefined;
    if (cp) {
      const expectedSig = signCheckpointPayload(
        signingSecret,
        cp.org_id,
        cp.seq_through,
        cp.total_entries,
        cp.head_hash,
        cp.created_at
      );
      const sigMatch =
        cp.signature.length === expectedSig.length &&
        crypto.timingSafeEqual(Buffer.from(cp.signature, 'hex'), Buffer.from(expectedSig, 'hex'));

      const anchorRow = rows.find((r) => r.seq === cp.seq_through);
      const anchorOk = cp.seq_through === 0 ? cp.head_hash === 'GENESIS' : anchorRow?.entry_hash === cp.head_hash;
      checkpointVerified = sigMatch && anchorOk;
      if (!checkpointVerified) {
        return {
          valid: false,
          totalEntries: rows.length,
          brokenAtSeq: cp.seq_through,
          reason: 'Signed checkpoint verification failed (history rewrite or forged checkpoint)',
          headHash: expectedPrev,
          checkpointVerified: false,
        };
      }
    }
  }

  return {
    valid: true,
    totalEntries: rows.length,
    brokenAtSeq: null,
    reason: null,
    headHash: expectedPrev,
    checkpointVerified,
  };
}
