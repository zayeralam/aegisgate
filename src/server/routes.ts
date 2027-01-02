import crypto from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../config.ts';
import { appendAuditLog, createSignedCheckpoint, verifyAuditChain, type AuditLogRow } from '../db/audit.ts';
import type { DlpMode, PolicyRecord } from '../db/schema.ts';
import { estimateTokens, inspectAndExecuteGateway, type ChatMessage } from '../engine/gateway.ts';
import { checkAndRecordTokenUsage, SharedRateLimiter } from '../engine/rateLimiter.ts';
import { validateDestinationUrlWithDns, type ToolCallInput } from '../engine/toolPolicy.ts';
import {
  applySubscriptionUpgrade,
  createStripeCheckoutSession,
  PLANS,
  recordWebhookEventIfNew,
  verifyStripeWebhookSignature,
  type PlanTier,
} from './billing.ts';
import { logStructured } from './logger.ts';
import {
  authenticateSession,
  createSession,
  hashPassword,
  hasRole,
  readJsonBody,
  readRawBody,
  sendJson,
  sha256Hex,
  verifyCsrf,
  verifyPassword,
} from './security.ts';

const rateLimiter = new SharedRateLimiter();

function parseMessages(raw: unknown): ChatMessage[] | null {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 50) return null;
  const validRoles = new Set(['system', 'user', 'assistant', 'tool']);
  const out: ChatMessage[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') return null;
    const rec = item as Record<string, unknown>;
    if (typeof rec.role !== 'string' || !validRoles.has(rec.role)) return null;
    if (typeof rec.content !== 'string' || rec.content.length > 32000) return null;
    out.push({ role: rec.role as ChatMessage['role'], content: rec.content });
  }
  return out;
}

function parseToolCalls(raw: unknown): ToolCallInput[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw) || raw.length > 20) return undefined;
  const out: ToolCallInput[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;
    if (typeof rec.name !== 'string' || !rec.name.trim()) continue;
    const args =
      rec.arguments && typeof rec.arguments === 'object' && !Array.isArray(rec.arguments)
        ? (rec.arguments as Record<string, unknown>)
        : {};
    out.push({ name: rec.name.trim(), arguments: args });
  }
  return out;
}

function getPolicy(db: DatabaseSync, orgId: string): PolicyRecord {
  const row = db.prepare('SELECT * FROM policies WHERE org_id = ?').get(orgId) as PolicyRecord | undefined;
  if (!row) {
    throw Object.assign(new Error('Organization policy not found'), { statusCode: 500 });
  }
  return row;
}

function csvCell(value: unknown): string {
  let str = String(value ?? '');
  // Neutralize spreadsheet formula injection (=, +, -, @, tab, CR)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export async function handleApiRequest(
  req: IncomingMessage,
  res: ServerResponse,
  db: DatabaseSync,
  config: AppConfig,
  pathname: string,
  searchParams?: URLSearchParams
): Promise<boolean> {
  const method = req.method ?? 'GET';

  if (method === 'GET' && pathname === '/api/health') {
    sendJson(res, 200, { status: 'ok', service: 'ciphragate', version: '1.0.0' });
    return true;
  }

  if (method === 'GET' && pathname === '/api/ready') {
    try {
      db.prepare('SELECT 1 AS ok').get();
      sendJson(res, 200, { ready: true, db: 'sqlite-wal' });
    } catch {
      sendJson(res, 503, { ready: false, error: 'Database unavailable' });
    }
    return true;
  }

  // Stripe Webhook (verified via raw-body HMAC-SHA256 Stripe-Signature + idempotency table)
  if (method === 'POST' && pathname === '/api/billing/webhook') {
    const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET ?? '';
    if (!webhookSecret) {
      sendJson(res, 503, { error: 'STRIPE_WEBHOOK_SECRET is not configured' });
      return true;
    }
    const rawBody = await readRawBody(req, config.maxBodyBytes);
    const sigHeader = typeof req.headers['stripe-signature'] === 'string' ? req.headers['stripe-signature'] : undefined;
    if (!verifyStripeWebhookSignature(rawBody, sigHeader, webhookSecret)) {
      sendJson(res, 400, { error: 'Invalid Stripe webhook signature' });
      return true;
    }
    let event: {
      id?: string;
      type?: string;
      data?: { object?: { id?: string; client_reference_id?: string; metadata?: Record<string, string> } };
    };
    try {
      event = JSON.parse(rawBody);
    } catch {
      sendJson(res, 400, { error: 'Invalid webhook JSON' });
      return true;
    }
    const eventId = typeof event.id === 'string' && event.id.trim() ? event.id.trim() : '';
    const eventType = typeof event.type === 'string' ? event.type : 'unknown';
    const sessionObj = event.data?.object;
    const orgId = sessionObj?.metadata?.org_id ?? sessionObj?.client_reference_id ?? null;

    if (eventId && !recordWebhookEventIfNew(db, eventId, eventType, orgId)) {
      sendJson(res, 200, { received: true, duplicate: true });
      return true;
    }

    if (eventType === 'checkout.session.completed' && orgId) {
      const plan = sessionObj?.metadata?.plan as PlanTier | undefined;
      if (plan === 'pro' || plan === 'enterprise') {
        const orgExists = db.prepare('SELECT id FROM orgs WHERE id = ?').get(orgId);
        if (orgExists) {
          applySubscriptionUpgrade(db, orgId, plan, 'stripe-webhook', sessionObj?.id ?? 'stripe');
        }
      }
    } else if (eventType === 'customer.subscription.deleted' && orgId) {
      const orgExists = db.prepare('SELECT id FROM orgs WHERE id = ?').get(orgId);
      if (orgExists) {
        applySubscriptionUpgrade(db, orgId, 'starter', 'stripe-webhook', sessionObj?.id ?? 'stripe-cancel');
      }
    }
    sendJson(res, 200, { received: true, duplicate: false });
    return true;
  }

  // Multi-tenant Customer Organization Self-Serve Registration
  if (method === 'POST' && pathname === '/api/auth/register') {
    const body = await readJsonBody(req, config.maxBodyBytes);
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    const orgName = typeof body.orgName === 'string' ? body.orgName.trim() : '';

    if (!email || !email.includes('@') || password.length < 10 || !name || !orgName) {
      sendJson(res, 400, { error: 'Valid name, orgName, email, and password (min 10 chars) are required' });
      return true;
    }
    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      sendJson(res, 409, { error: 'An account with this email already exists' });
      return true;
    }

    const orgId = crypto.randomUUID();
    const userId = crypto.randomUUID();
    const policyId = crypto.randomUUID();
    const now = new Date().toISOString();
    const slug = `${orgName.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 32)}-${orgId.slice(0, 6)}`;
    const { hash, salt } = hashPassword(password);
    const initialApiKey = `cg_live_${crypto.randomBytes(24).toString('hex')}`;

    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('INSERT INTO orgs (id, name, slug, plan, created_at) VALUES (?, ?, ?, ?, ?)').run(
        orgId,
        orgName,
        slug,
        'starter',
        now
      );
      db.prepare(
        'INSERT INTO users (id, org_id, email, name, role, password_hash, password_salt, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      ).run(userId, orgId, email, name, 'admin', hash, salt, now);
      db.prepare(
        `INSERT INTO policies (id, org_id, name, dlp_mode, injection_threshold, block_on_injection, allowed_tools_json, blocked_tools_json, upstream_url, daily_token_budget, updated_at)
         VALUES (?, ?, ?, 'redact', 65, 1, ?, ?, NULL, ?, ?)`
      ).run(
        policyId,
        orgId,
        'Default Zero-Trust Policy',
        JSON.stringify(['search_docs', 'get_ticket', 'sql_read', 'http_fetch']),
        JSON.stringify(['shell_exec', 'delete_database', 'drop_table']),
        PLANS.starter.dailyTokenBudget,
        now
      );
      db.prepare(
        `INSERT INTO api_keys (id, org_id, name, key_prefix, key_hash, scopes, rpm_limit, daily_token_limit, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, 'gateway:invoke', ?, ?, ?, ?)`
      ).run(
        crypto.randomUUID(),
        orgId,
        'Default Starter Key',
        initialApiKey.slice(0, 14),
        sha256Hex(initialApiKey),
        PLANS.starter.rpmLimit,
        PLANS.starter.dailyTokenBudget,
        userId,
        now
      );
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    const session = createSession(db, { id: userId, org_id: orgId }, config.sessionTtlMs);
    const cookieFlags = [
      `ciphra_session=${encodeURIComponent(session.rawToken)}`,
      'HttpOnly',
      'SameSite=Strict',
      'Path=/',
      `Max-Age=${Math.floor(config.sessionTtlMs / 1000)}`,
    ];
    if (config.cookieSecure) cookieFlags.push('Secure');
    res.setHeader('Set-Cookie', cookieFlags.join('; '));

    appendAuditLog(db, {
      orgId,
      actorType: 'user',
      actorId: userId,
      eventType: 'auth.login',
      action: 'POST /api/auth/register',
      decision: 'info',
      riskScore: 0,
      findings: [],
      metadata: { orgName, email, plan: 'starter' },
    });

    sendJson(res, 201, {
      user: { id: userId, orgId, email, name, role: 'admin' },
      org: { id: orgId, name: orgName, slug, plan: 'starter' },
      csrfToken: session.csrfToken,
      initialApiKey,
    });
    return true;
  }

  // OpenAI-compatible AI Gateway Proxy (Bearer API key auth)
  if (method === 'POST' && pathname === '/v1/chat/completions') {
    const authHeader = req.headers.authorization;
    if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
      sendJson(res, 401, { error: { message: 'Missing or invalid Bearer API key', type: 'authentication_error' } });
      return true;
    }

    const rawKey = authHeader.slice('Bearer '.length).trim();
    const keyHash = sha256Hex(rawKey);
    const keyRow = db
      .prepare('SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL')
      .get(keyHash) as
      | {
          id: string;
          org_id: string;
          name: string;
          rpm_limit: number;
          daily_token_limit: number;
        }
      | undefined;

    if (!keyRow) {
      sendJson(res, 401, { error: { message: 'Invalid or revoked API key', type: 'authentication_error' } });
      return true;
    }

    const rpm = rateLimiter.checkAndConsume(db, `key:${keyRow.id}`, keyRow.rpm_limit);
    if (!rpm.allowed) {
      res.setHeader('Retry-After', String(rpm.retryAfterSec));
      sendJson(res, 429, { error: { message: 'API key rate limit exceeded', type: 'rate_limit_error' } });
      return true;
    }

    const orgRpm = rateLimiter.checkAndConsume(db, `org:${keyRow.org_id}`, Math.max(keyRow.rpm_limit * 5, 300));
    if (!orgRpm.allowed) {
      res.setHeader('Retry-After', String(orgRpm.retryAfterSec));
      sendJson(res, 429, { error: { message: 'Organization rate limit exceeded', type: 'rate_limit_error' } });
      return true;
    }

    const body = await readJsonBody(req, config.maxBodyBytes);
    const model = typeof body.model === 'string' && body.model.trim() ? body.model.trim() : 'gpt-4o-mini';
    const messages = parseMessages(body.messages);
    if (!messages) {
      sendJson(res, 400, { error: { message: 'Invalid messages array', type: 'invalid_request_error' } });
      return true;
    }

    const estimated = estimateTokens(messages);
    const budget = checkAndRecordTokenUsage(db, keyRow.id, estimated, keyRow.daily_token_limit);
    if (!budget.allowed) {
      sendJson(res, 429, {
        error: {
          message: `Daily token budget exceeded (${budget.usedToday}/${budget.limit})`,
          type: 'quota_exceeded',
        },
      });
      return true;
    }

    db.prepare('UPDATE api_keys SET last_used_at = ? WHERE id = ?').run(new Date().toISOString(), keyRow.id);
    const policy = getPolicy(db, keyRow.org_id);
    const toolCalls = parseToolCalls(body.tool_calls);

    const correlationId =
      typeof req.headers['x-request-id'] === 'string' && req.headers['x-request-id'].trim()
        ? req.headers['x-request-id'].trim().slice(0, 64)
        : crypto.randomUUID();
    res.setHeader('X-Request-Id', correlationId);

    const result = await inspectAndExecuteGateway(
      db,
      policy,
      { type: 'api_key', id: keyRow.id },
      { model, messages, tool_calls: toolCalls },
      { upstreamTimeoutMs: config.upstreamTimeoutMs, correlationId }
    );

    logStructured({
      level: result.decision === 'block' ? 'warn' : 'info',
      event: 'gateway.completions',
      correlationId,
      orgId: keyRow.org_id,
      decision: result.decision,
      riskScore: result.riskScore,
    });

    if (result.decision === 'block') {
      sendJson(res, 403, {
        error: {
          message: result.blockReason ?? 'Blocked by CiphraGate security policy',
          type: 'policy_violation',
          risk_score: result.riskScore,
          audit_id: result.auditId,
        },
      });
      return true;
    }

    sendJson(res, 200, result.response);
    return true;
  }

  // Auth routes
  if (method === 'POST' && pathname === '/api/auth/login') {
    const body = await readJsonBody(req, config.maxBodyBytes);
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';

    if (!email || !password) {
      sendJson(res, 400, { error: 'Email and password are required' });
      return true;
    }

    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email) as
      | {
          id: string;
          org_id: string;
          email: string;
          name: string;
          role: string;
          password_hash: string;
          password_salt: string;
          failed_attempts: number;
          locked_until: number | null;
        }
      | undefined;

    if (!user) {
      sendJson(res, 401, { error: 'Invalid credentials' });
      return true;
    }

    if (user.locked_until && user.locked_until > Date.now()) {
      sendJson(res, 423, { error: 'Account temporarily locked due to repeated failed attempts' });
      return true;
    }

    if (!verifyPassword(password, user.password_hash, user.password_salt)) {
      const nextAttempts = user.failed_attempts + 1;
      const lockedUntil = nextAttempts >= config.loginMaxAttempts ? Date.now() + config.loginLockoutMs : null;
      db.prepare('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?').run(
        nextAttempts,
        lockedUntil,
        user.id
      );
      appendAuditLog(db, {
        orgId: user.org_id,
        actorType: 'user',
        actorId: user.id,
        eventType: 'auth.login_failed',
        action: 'POST /api/auth/login',
        decision: 'block',
        riskScore: 40,
        findings: [{ reason: 'Invalid password', attempts: nextAttempts }],
        metadata: { email: user.email },
      });
      sendJson(res, 401, { error: 'Invalid credentials' });
      return true;
    }

    db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(user.id);
    const session = createSession(db, user, config.sessionTtlMs);
    const cookieFlags = [
      `ciphra_session=${encodeURIComponent(session.rawToken)}`,
      'HttpOnly',
      'SameSite=Strict',
      'Path=/',
      `Max-Age=${Math.floor(config.sessionTtlMs / 1000)}`,
    ];
    if (config.cookieSecure) cookieFlags.push('Secure');
    res.setHeader('Set-Cookie', cookieFlags.join('; '));

    appendAuditLog(db, {
      orgId: user.org_id,
      actorType: 'user',
      actorId: user.id,
      eventType: 'auth.login',
      action: 'POST /api/auth/login',
      decision: 'info',
      riskScore: 0,
      findings: [],
      metadata: { email: user.email },
    });

    sendJson(res, 200, {
      user: { id: user.id, orgId: user.org_id, email: user.email, name: user.name, role: user.role },
      csrfToken: session.csrfToken,
    });
    return true;
  }

  // All remaining /api/* routes require a valid session
  if (!pathname.startsWith('/api/')) {
    return false;
  }

  const user = authenticateSession(db, req);
  if (!user) {
    sendJson(res, 401, { error: 'Authentication required' });
    return true;
  }

  // Enforce CSRF token on all state-changing authenticated requests
  if (method !== 'GET' && method !== 'HEAD' && !verifyCsrf(req, user)) {
    sendJson(res, 403, { error: 'Invalid or missing CSRF token' });
    return true;
  }

  if (method === 'POST' && pathname === '/api/auth/logout') {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(user.sessionId);
    res.setHeader('Set-Cookie', 'ciphra_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
    appendAuditLog(db, {
      orgId: user.orgId,
      actorType: 'user',
      actorId: user.userId,
      eventType: 'auth.logout',
      action: 'POST /api/auth/logout',
      decision: 'info',
      riskScore: 0,
      findings: [],
      metadata: {},
    });
    sendJson(res, 200, { ok: true });
    return true;
  }

  if (method === 'GET' && pathname === '/api/auth/me') {
    const org = db.prepare('SELECT id, name, slug, plan FROM orgs WHERE id = ?').get(user.orgId);
    sendJson(res, 200, {
      user: { id: user.userId, orgId: user.orgId, email: user.email, name: user.name, role: user.role },
      org,
      csrfToken: user.csrfToken,
    });
    return true;
  }

  if (method === 'GET' && pathname === '/api/overview') {
    const stats = db
      .prepare(
        `SELECT
           COUNT(*) AS totalEvents,
           SUM(CASE WHEN event_type = 'gateway.inspect' THEN 1 ELSE 0 END) AS totalInspections,
           SUM(CASE WHEN decision = 'block' THEN 1 ELSE 0 END) AS blockedCount,
           SUM(CASE WHEN decision = 'redact' THEN 1 ELSE 0 END) AS redactedCount,
           COALESCE(AVG(CASE WHEN event_type = 'gateway.inspect' THEN risk_score END), 0) AS avgRiskScore
         FROM audit_logs
         WHERE org_id = ?`
      )
      .get(user.orgId) as Record<string, number>;

    const dayKey = new Date().toISOString().slice(0, 10);
    const tokenRow = db
      .prepare(
        `SELECT COALESCE(SUM(u.token_count), 0) AS tokensToday
         FROM usage_counters u
         JOIN api_keys k ON k.id = u.key_id
         WHERE k.org_id = ? AND u.day_key = ?`
      )
      .get(user.orgId, dayKey) as { tokensToday: number };

    const activeKeys = db
      .prepare('SELECT COUNT(*) AS cnt FROM api_keys WHERE org_id = ? AND revoked_at IS NULL')
      .get(user.orgId) as { cnt: number };

    const chain = verifyAuditChain(db, user.orgId, process.env.CIPHRA_AUDIT_SIGNING_SECRET);

    sendJson(res, 200, {
      stats: {
        totalEvents: stats.totalEvents ?? 0,
        totalInspections: stats.totalInspections ?? 0,
        blockedCount: stats.blockedCount ?? 0,
        redactedCount: stats.redactedCount ?? 0,
        avgRiskScore: Math.round((stats.avgRiskScore ?? 0) * 10) / 10,
        tokensToday: tokenRow.tokensToday ?? 0,
        activeApiKeys: activeKeys.cnt ?? 0,
      },
      chainIntegrity: chain,
    });
    return true;
  }

  if (method === 'GET' && pathname === '/api/policy') {
    const policy = getPolicy(db, user.orgId);
    sendJson(res, 200, {
      policy: {
        ...policy,
        allowed_tools: JSON.parse(policy.allowed_tools_json),
        blocked_tools: JSON.parse(policy.blocked_tools_json),
        block_on_injection: policy.block_on_injection === 1,
      },
    });
    return true;
  }

  if (method === 'PUT' && pathname === '/api/policy') {
    if (!hasRole(user, ['admin', 'security_analyst'])) {
      sendJson(res, 403, { error: 'Insufficient permissions (admin or security_analyst required)' });
      return true;
    }

    const body = await readJsonBody(req, config.maxBodyBytes);
    const current = getPolicy(db, user.orgId);

    const dlpMode = body.dlp_mode ?? current.dlp_mode;
    if (dlpMode !== 'block' && dlpMode !== 'redact' && dlpMode !== 'audit') {
      sendJson(res, 400, { error: 'dlp_mode must be block, redact, or audit' });
      return true;
    }

    const threshold =
      typeof body.injection_threshold === 'number'
        ? Math.max(10, Math.min(100, Math.round(body.injection_threshold)))
        : current.injection_threshold;

    const blockOnInj =
      typeof body.block_on_injection === 'boolean' ? (body.block_on_injection ? 1 : 0) : current.block_on_injection;

    const allowedTools = Array.isArray(body.allowed_tools)
      ? body.allowed_tools.filter((t): t is string => typeof t === 'string' && t.trim().length > 0).map((t) => t.trim())
      : (JSON.parse(current.allowed_tools_json) as string[]);

    const blockedTools = Array.isArray(body.blocked_tools)
      ? body.blocked_tools.filter((t): t is string => typeof t === 'string' && t.trim().length > 0).map((t) => t.trim())
      : (JSON.parse(current.blocked_tools_json) as string[]);

    let upstreamUrl = current.upstream_url;
    if (body.upstream_url !== undefined) {
      if (body.upstream_url === null || body.upstream_url === '') {
        upstreamUrl = null;
      } else if (typeof body.upstream_url === 'string') {
        const destCheck = await validateDestinationUrlWithDns(body.upstream_url.trim());
        if (!destCheck.safe) {
          sendJson(res, 400, { error: `Invalid upstream_url: ${destCheck.reason}` });
          return true;
        }
        upstreamUrl = body.upstream_url.trim();
      } else {
        sendJson(res, 400, { error: 'upstream_url must be a string or null' });
        return true;
      }
    }

    const updatedAt = new Date().toISOString();
    db.prepare(
      `UPDATE policies
       SET dlp_mode = ?, injection_threshold = ?, block_on_injection = ?,
           allowed_tools_json = ?, blocked_tools_json = ?, upstream_url = ?, updated_at = ?
       WHERE org_id = ?`
    ).run(
      dlpMode as DlpMode,
      threshold,
      blockOnInj,
      JSON.stringify(allowedTools),
      JSON.stringify(blockedTools),
      upstreamUrl,
      updatedAt,
      user.orgId
    );

    appendAuditLog(db, {
      orgId: user.orgId,
      actorType: 'user',
      actorId: user.userId,
      eventType: 'policy.update',
      action: 'PUT /api/policy',
      decision: 'info',
      riskScore: 0,
      findings: [],
      metadata: { dlpMode, threshold, blockOnInj, allowedTools, blockedTools },
    });

    sendJson(res, 200, { ok: true, updated_at: updatedAt });
    return true;
  }

  if (method === 'GET' && pathname === '/api/keys') {
    const keys = db
      .prepare(
        `SELECT id, name, key_prefix, scopes, rpm_limit, daily_token_limit, revoked_at, created_at, last_used_at
         FROM api_keys WHERE org_id = ? ORDER BY created_at DESC`
      )
      .all(user.orgId);
    sendJson(res, 200, { keys });
    return true;
  }

  if (method === 'POST' && pathname === '/api/keys') {
    if (!hasRole(user, ['admin', 'developer'])) {
      sendJson(res, 403, { error: 'Insufficient permissions' });
      return true;
    }
    const body = await readJsonBody(req, config.maxBodyBytes);
    const name = typeof body.name === 'string' && body.name.trim() ? body.name.trim().slice(0, 64) : 'Production Key';
    const rpmLimit = typeof body.rpm_limit === 'number' ? Math.max(1, Math.min(5000, Math.round(body.rpm_limit))) : 60;
    const dailyLimit =
      typeof body.daily_token_limit === 'number'
        ? Math.max(1000, Math.min(50_000_000, Math.round(body.daily_token_limit)))
        : 250_000;

    const rawKey = `cg_live_${crypto.randomBytes(24).toString('hex')}`;
    const keyHash = sha256Hex(rawKey);
    const keyPrefix = rawKey.slice(0, 14);
    const id = crypto.randomUUID();
    const createdAt = new Date().toISOString();

    db.prepare(
      `INSERT INTO api_keys (id, org_id, name, key_prefix, key_hash, scopes, rpm_limit, daily_token_limit, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, 'gateway:invoke', ?, ?, ?, ?)`
    ).run(id, user.orgId, name, keyPrefix, keyHash, rpmLimit, dailyLimit, user.userId, createdAt);

    appendAuditLog(db, {
      orgId: user.orgId,
      actorType: 'user',
      actorId: user.userId,
      eventType: 'apikey.create',
      action: 'POST /api/keys',
      decision: 'info',
      riskScore: 0,
      findings: [],
      metadata: { keyId: id, name, keyPrefix, rpmLimit, dailyLimit },
    });

    sendJson(res, 201, {
      key: { id, name, key_prefix: keyPrefix, rpm_limit: rpmLimit, daily_token_limit: dailyLimit, created_at: createdAt },
      plaintextKey: rawKey,
    });
    return true;
  }

  if (method === 'DELETE' && pathname.startsWith('/api/keys/')) {
    if (!hasRole(user, ['admin', 'security_analyst', 'developer'])) {
      sendJson(res, 403, { error: 'Insufficient permissions' });
      return true;
    }
    const keyId = pathname.slice('/api/keys/'.length).trim();
    const existing = db
      .prepare('SELECT id, name FROM api_keys WHERE id = ? AND org_id = ?')
      .get(keyId, user.orgId) as { id: string; name: string } | undefined;

    if (!existing) {
      sendJson(res, 404, { error: 'API key not found' });
      return true;
    }

    db.prepare('UPDATE api_keys SET revoked_at = ? WHERE id = ?').run(new Date().toISOString(), keyId);
    appendAuditLog(db, {
      orgId: user.orgId,
      actorType: 'user',
      actorId: user.userId,
      eventType: 'apikey.revoke',
      action: `DELETE /api/keys/${keyId}`,
      decision: 'info',
      riskScore: 0,
      findings: [],
      metadata: { keyId, name: existing.name },
    });

    sendJson(res, 200, { ok: true });
    return true;
  }

  if (method === 'GET' && pathname === '/api/audit/export') {
    const format = searchParams?.get('format') === 'csv' ? 'csv' : 'json';
    const rows = db
      .prepare('SELECT * FROM audit_logs WHERE org_id = ? ORDER BY seq ASC')
      .all(user.orgId) as unknown as AuditLogRow[];
    const integrity = verifyAuditChain(db, user.orgId);

    if (format === 'csv') {
      const header = ['seq', 'id', 'event_type', 'actor_type', 'action', 'decision', 'risk_score', 'prev_hash', 'entry_hash', 'created_at'].join(',');
      const lines = rows.map((r) =>
        [r.seq, r.id, r.event_type, r.actor_type, r.action, r.decision, r.risk_score, r.prev_hash, r.entry_hash, r.created_at]
          .map(csvCell)
          .join(',')
      );
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="ciphragate-audit-evidence.csv"');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.end([header, ...lines].join('\n'));
      return true;
    }

    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="ciphragate-audit-evidence.json"');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.end(
      JSON.stringify(
        {
          exportedAt: new Date().toISOString(),
          orgId: user.orgId,
          chainIntegrity: integrity,
          totalEntries: rows.length,
          entries: rows.map((r) => ({
            ...r,
            findings: JSON.parse(r.findings_json),
            metadata: JSON.parse(r.metadata_json),
          })),
        },
        null,
        2
      )
    );
    return true;
  }

  if (method === 'GET' && pathname === '/api/audit') {
    const rows = db
      .prepare('SELECT * FROM audit_logs WHERE org_id = ? ORDER BY seq DESC LIMIT 100')
      .all(user.orgId) as unknown as AuditLogRow[];
    sendJson(res, 200, {
      logs: rows.map((r) => ({
        ...r,
        findings: JSON.parse(r.findings_json),
        metadata: JSON.parse(r.metadata_json),
      })),
    });
    return true;
  }

  if (method === 'POST' && pathname === '/api/audit/checkpoint') {
    if (!hasRole(user, ['admin', 'security_analyst'])) {
      sendJson(res, 403, { error: 'Insufficient permissions (admin or security_analyst required)' });
      return true;
    }
    const secret = process.env.CIPHRA_AUDIT_SIGNING_SECRET ?? '';
    const cp = createSignedCheckpoint(db, user.orgId, secret, process.env.CIPHRA_CHECKPOINT_ANCHOR_PATH);
    appendAuditLog(db, {
      orgId: user.orgId,
      actorType: 'user',
      actorId: user.userId,
      eventType: 'audit.checkpoint',
      action: 'POST /api/audit/checkpoint',
      decision: 'info',
      riskScore: 0,
      findings: [],
      metadata: { checkpointId: cp.id, seqThrough: cp.seq_through },
    });
    sendJson(res, 201, { checkpoint: cp });
    return true;
  }

  if (method === 'POST' && pathname === '/api/audit/verify') {
    const result = verifyAuditChain(db, user.orgId, process.env.CIPHRA_AUDIT_SIGNING_SECRET);
    appendAuditLog(db, {
      orgId: user.orgId,
      actorType: 'user',
      actorId: user.userId,
      eventType: 'audit.verify',
      action: 'POST /api/audit/verify',
      decision: result.valid ? 'info' : 'block',
      riskScore: result.valid ? 0 : 100,
      findings: result.valid ? [] : [{ reason: result.reason, brokenAtSeq: result.brokenAtSeq }],
      metadata: { totalEntries: result.totalEntries, valid: result.valid, checkpointVerified: result.checkpointVerified },
    });
    sendJson(res, 200, result);
    return true;
  }

  if (method === 'GET' && pathname === '/api/billing/status') {
    const org = db.prepare('SELECT id, name, slug, plan FROM orgs WHERE id = ?').get(user.orgId) as {
      id: string;
      name: string;
      slug: string;
      plan: PlanTier;
    };
    const policy = getPolicy(db, user.orgId);
    sendJson(res, 200, {
      org,
      dailyTokenBudget: policy.daily_token_budget,
      stripeConfigured: Boolean(process.env.STRIPE_SECRET_KEY),
      plans: Object.values(PLANS),
    });
    return true;
  }

  if (method === 'POST' && pathname === '/api/billing/checkout') {
    if (!hasRole(user, ['admin'])) {
      sendJson(res, 403, { error: 'Only organization admins can manage billing' });
      return true;
    }
    const stripeKey = process.env.STRIPE_SECRET_KEY;
    if (!stripeKey) {
      sendJson(res, 400, {
        error: 'STRIPE_SECRET_KEY is not configured on the server. Set STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET to enable live Stripe Checkout.',
      });
      return true;
    }
    const body = await readJsonBody(req, config.maxBodyBytes);
    const plan = body.plan === 'pro' || body.plan === 'enterprise' ? body.plan : null;
    if (!plan) {
      sendJson(res, 400, { error: 'plan must be "pro" or "enterprise"' });
      return true;
    }
    const org = db.prepare('SELECT id, name FROM orgs WHERE id = ?').get(user.orgId) as { id: string; name: string };
    const hostHeader = req.headers.host ?? `${config.host}:${config.port}`;
    const proto = config.cookieSecure ? 'https' : 'http';
    const session = await createStripeCheckoutSession({
      stripeSecretKey: stripeKey,
      orgId: org.id,
      orgName: org.name,
      customerEmail: user.email,
      plan,
      successUrl: `${proto}://${hostHeader}/?billing=success`,
      cancelUrl: `${proto}://${hostHeader}/?billing=cancelled`,
    });
    sendJson(res, 200, { checkoutUrl: session.url, sessionId: session.id });
    return true;
  }

  if (method === 'POST' && pathname === '/api/playground/inspect') {
    const body = await readJsonBody(req, config.maxBodyBytes);
    const model = typeof body.model === 'string' && body.model.trim() ? body.model.trim() : 'gpt-4o-mini';
    const messages = parseMessages(body.messages);
    if (!messages) {
      sendJson(res, 400, { error: 'Invalid messages array' });
      return true;
    }
    const toolCalls = parseToolCalls(body.tool_calls);
    const policy = getPolicy(db, user.orgId);
    const result = await inspectAndExecuteGateway(
      db,
      policy,
      { type: 'user', id: user.userId },
      { model, messages, tool_calls: toolCalls },
      {
        upstreamTimeoutMs: config.upstreamTimeoutMs,
        simulateOnly: Boolean(body.simulateOnly),
      }
    );
    sendJson(res, 200, result);
    return true;
  }

  sendJson(res, 404, { error: 'API endpoint not found' });
  return true;
}
