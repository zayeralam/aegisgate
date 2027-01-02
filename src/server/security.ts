import crypto from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { DatabaseSync } from 'node:sqlite';
import type { UserRole } from '../db/schema.ts';

export interface AuthenticatedUser {
  sessionId: string;
  userId: string;
  orgId: string;
  email: string;
  name: string;
  role: UserRole;
  csrfToken: string;
}

export function hashPassword(password: string, saltHex?: string): { hash: string; salt: string } {
  const salt = saltHex ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash: derived, salt };
}

export function verifyPassword(password: string, expectedHashHex: string, saltHex: string): boolean {
  const derived = crypto.scryptSync(password, saltHex, 64);
  const expected = Buffer.from(expectedHashHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function applySecurityHeaders(res: ServerResponse): void {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cache-Control', 'no-store');
}

export function sendJson(res: ServerResponse, status: number, body: unknown): void {
  applySecurityHeaders(res);
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(body));
}

export function parseCookies(req: IncomingMessage): Record<string, string> {
  const header = req.headers.cookie;
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = decodeURIComponent(part.slice(idx + 1).trim());
    if (key && key !== '__proto__' && key !== 'constructor' && key !== 'prototype') {
      out[key] = val;
    }
  }
  return out;
}

function stripDangerousKeys(obj: unknown): unknown {
  if (Array.isArray(obj)) {
    return obj.map(stripDangerousKeys);
  }
  if (obj !== null && typeof obj === 'object') {
    const clean: Record<string, unknown> = Object.create(null);
    for (const [k, v] of Object.entries(obj)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      clean[k] = stripDangerousKeys(v);
    }
    return clean;
  }
  return obj;
}

export async function readRawBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let aborted = false;

    req.on('data', (chunk: Buffer) => {
      if (aborted) return;
      total += chunk.length;
      if (total > maxBytes) {
        aborted = true;
        reject(Object.assign(new Error('Request body too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (!aborted) resolve(Buffer.concat(chunks).toString('utf8'));
    });

    req.on('error', (err) => {
      if (!aborted) reject(err);
    });
  });
}

export async function readJsonBody(req: IncomingMessage, maxBytes: number): Promise<Record<string, unknown>> {
  const raw = (await readRawBody(req, maxBytes)).trim();
  if (!raw) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 });
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw Object.assign(new Error('JSON body must be an object'), { statusCode: 400 });
  }
  return stripDangerousKeys(parsed) as Record<string, unknown>;
}

export function createSession(
  db: DatabaseSync,
  user: { id: string; org_id: string },
  ttlMs: number
): { rawToken: string; csrfToken: string; expiresAt: number } {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const csrfToken = crypto.randomBytes(24).toString('hex');
  const tokenHash = sha256Hex(rawToken);
  const expiresAt = Date.now() + ttlMs;
  const sessionId = crypto.randomUUID();

  db.prepare(
    'INSERT INTO sessions (id, user_id, org_id, token_hash, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
  ).run(sessionId, user.id, user.org_id, tokenHash, csrfToken, expiresAt, new Date().toISOString());

  return { rawToken, csrfToken, expiresAt };
}

export function authenticateSession(db: DatabaseSync, req: IncomingMessage): AuthenticatedUser | null {
  const cookies = parseCookies(req);
  const rawToken = cookies.ciphra_session;
  if (!rawToken) return null;

  const tokenHash = sha256Hex(rawToken);
  const row = db
    .prepare(
      `SELECT s.id AS sessionId, s.user_id AS userId, s.org_id AS orgId, s.csrf_token AS csrfToken, s.expires_at AS expiresAt,
              u.email, u.name, u.role
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`
    )
    .get(tokenHash) as
    | {
        sessionId: string;
        userId: string;
        orgId: string;
        csrfToken: string;
        expiresAt: number;
        email: string;
        name: string;
        role: UserRole;
      }
    | undefined;

  if (!row) return null;
  if (row.expiresAt < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(row.sessionId);
    return null;
  }

  return {
    sessionId: row.sessionId,
    userId: row.userId,
    orgId: row.orgId,
    email: row.email,
    name: row.name,
    role: row.role,
    csrfToken: row.csrfToken,
  };
}

export function verifyCsrf(req: IncomingMessage, user: AuthenticatedUser): boolean {
  const headerToken = req.headers['x-csrf-token'];
  if (typeof headerToken !== 'string' || headerToken.length !== user.csrfToken.length) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(headerToken), Buffer.from(user.csrfToken));
}

export function hasRole(user: AuthenticatedUser, allowed: UserRole[]): boolean {
  return allowed.includes(user.role);
}
