import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { DatabaseSync } from 'node:sqlite';
import { loadConfig, type AppConfig } from '../config.ts';
import { appendAuditLog } from '../db/audit.ts';
import { openDatabase } from '../db/schema.ts';
import { logStructured } from './logger.ts';
import { handleApiRequest } from './routes.ts';
import { applySecurityHeaders, hashPassword, sendJson, sha256Hex } from './security.ts';

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

export function seedDefaultTenant(db: DatabaseSync): { adminEmail: string; demoApiKey: string | null } {
  const existingOrg = db.prepare('SELECT id FROM orgs LIMIT 1').get() as { id: string } | undefined;
  const adminEmail = 'admin@ciphragate.local';

  if (existingOrg) {
    return { adminEmail, demoApiKey: null };
  }

  const orgId = crypto.randomUUID();
  const userId = crypto.randomUUID();
  const policyId = crypto.randomUUID();
  const now = new Date().toISOString();

  db.prepare('INSERT INTO orgs (id, name, slug, plan, created_at) VALUES (?, ?, ?, ?, ?)').run(
    orgId,
    'Acme FinTech AI',
    'acme-fintech-ai',
    'enterprise',
    now
  );

  const defaultPass = process.env.CIPHRA_ADMIN_PASSWORD ?? 'CiphraAdmin!2026';
  const { hash, salt } = hashPassword(defaultPass);

  db.prepare(
    'INSERT INTO users (id, org_id, email, name, role, password_hash, password_salt, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
  ).run(userId, orgId, adminEmail, 'Security Admin', 'admin', hash, salt, now);

  db.prepare(
    `INSERT INTO policies (id, org_id, name, dlp_mode, injection_threshold, block_on_injection, allowed_tools_json, blocked_tools_json, upstream_url, daily_token_budget, updated_at)
     VALUES (?, ?, ?, 'redact', 65, 1, ?, ?, NULL, 1000000, ?)`
  ).run(
    policyId,
    orgId,
    'Default Enterprise Zero-Trust Policy',
    JSON.stringify(['search_docs', 'get_ticket', 'sql_read', 'http_fetch']),
    JSON.stringify(['shell_exec', 'delete_database', 'drop_table']),
    now
  );

  const demoApiKey = `cg_live_${crypto.randomBytes(24).toString('hex')}`;
  db.prepare(
    `INSERT INTO api_keys (id, org_id, name, key_prefix, key_hash, scopes, rpm_limit, daily_token_limit, created_by, created_at)
     VALUES (?, ?, ?, ?, ?, 'gateway:invoke', 60, 250000, ?, ?)`
  ).run(crypto.randomUUID(), orgId, 'Default Agent Gateway Key', demoApiKey.slice(0, 14), sha256Hex(demoApiKey), userId, now);

  appendAuditLog(db, {
    orgId,
    actorType: 'system',
    actorId: 'bootstrap',
    eventType: 'policy.update',
    action: 'BOOTSTRAP_TENANT',
    decision: 'info',
    riskScore: 0,
    findings: [],
    metadata: { orgName: 'Acme FinTech AI' },
  });

  return { adminEmail, demoApiKey };
}

function serveStaticFile(res: ServerResponse, publicDir: string, pathname: string): void {
  const safePath = pathname === '/' ? '/index.html' : pathname;
  const resolvedPublic = path.resolve(publicDir);
  const targetPath = path.resolve(resolvedPublic, `.${safePath}`);

  // Strict path traversal prevention
  if (!targetPath.startsWith(resolvedPublic + path.sep) && targetPath !== resolvedPublic) {
    sendJson(res, 403, { error: 'Forbidden' });
    return;
  }

  if (!fs.existsSync(targetPath) || fs.statSync(targetPath).isDirectory()) {
    sendJson(res, 404, { error: 'Not found' });
    return;
  }

  const ext = path.extname(targetPath).toLowerCase();
  applySecurityHeaders(res);
  res.statusCode = 200;
  res.setHeader('Content-Type', MIME_TYPES[ext] ?? 'application/octet-stream');
  fs.createReadStream(targetPath).pipe(res);
}

export function createAppServer(customConfig?: Partial<AppConfig>): {
  server: http.Server;
  db: DatabaseSync;
  config: AppConfig;
  seedInfo: { adminEmail: string; demoApiKey: string | null };
} {
  const config = { ...loadConfig(), ...customConfig };
  const db = openDatabase(config.dbPath);
  const seedInfo = seedDefaultTenant(db);

  const server = http.createServer(async (req, res) => {
    const startMs = Date.now();
    const requestId =
      typeof req.headers['x-request-id'] === 'string' && req.headers['x-request-id'].trim()
        ? req.headers['x-request-id'].trim().slice(0, 64)
        : crypto.randomUUID();
    res.setHeader('X-Request-Id', requestId);

    try {
      const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
      const pathname = decodeURIComponent(url.pathname);

      if (pathname.startsWith('/api/') || pathname.startsWith('/v1/')) {
        await handleApiRequest(req, res, db, config, pathname, url.searchParams);
        logStructured({
          level: res.statusCode >= 500 ? 'error' : res.statusCode >= 400 ? 'warn' : 'info',
          event: 'http.request',
          correlationId: requestId,
          method: req.method ?? 'GET',
          path: pathname,
          status: res.statusCode,
          latencyMs: Date.now() - startMs,
        });
        return;
      }

      if (req.method === 'GET' || req.method === 'HEAD') {
        serveStaticFile(res, config.publicDir, pathname);
        return;
      }

      sendJson(res, 405, { error: 'Method not allowed' });
    } catch (err) {
      const status =
        err && typeof err === 'object' && 'statusCode' in err && typeof (err as { statusCode: unknown }).statusCode === 'number'
          ? (err as { statusCode: number }).statusCode
          : 500;
      const message = status < 500 && err instanceof Error ? err.message : 'Internal server error';
      sendJson(res, status, { error: message });
    }
  });

  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;

  return { server, db, config, seedInfo };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const { server, db, config, seedInfo } = createAppServer();
  server.listen(config.port, config.host, () => {
    console.log(`CiphraGate running at http://${config.host}:${config.port}`);
    console.log(`Admin login: ${seedInfo.adminEmail}`);
    if (seedInfo.demoApiKey) {
      console.log(`Initial Gateway API Key (save this): ${seedInfo.demoApiKey}`);
    }
  });

  const shutdown = () => {
    server.close(() => {
      db.close();
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
