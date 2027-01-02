import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export type UserRole = 'admin' | 'security_analyst' | 'developer' | 'viewer';
export type DlpMode = 'block' | 'redact' | 'audit';

export interface PolicyRecord {
  id: string;
  org_id: string;
  name: string;
  dlp_mode: DlpMode;
  injection_threshold: number;
  block_on_injection: number;
  allowed_tools_json: string;
  blocked_tools_json: string;
  upstream_url: string | null;
  daily_token_budget: number;
  updated_at: string;
}

export function openDatabase(dbPath: string): DatabaseSync {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS orgs (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      plan TEXT NOT NULL DEFAULT 'enterprise',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
      email TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin', 'security_analyst', 'developer', 'viewer')),
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until INTEGER,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      csrf_token TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS api_keys (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      key_prefix TEXT NOT NULL,
      key_hash TEXT NOT NULL UNIQUE,
      scopes TEXT NOT NULL DEFAULT 'gateway:invoke',
      rpm_limit INTEGER NOT NULL DEFAULT 60,
      daily_token_limit INTEGER NOT NULL DEFAULT 250000,
      revoked_at TEXT,
      created_by TEXT NOT NULL,
      created_at TEXT NOT NULL,
      last_used_at TEXT
    );

    CREATE TABLE IF NOT EXISTS policies (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL UNIQUE REFERENCES orgs(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      dlp_mode TEXT NOT NULL CHECK (dlp_mode IN ('block', 'redact', 'audit')) DEFAULT 'redact',
      injection_threshold INTEGER NOT NULL DEFAULT 65,
      block_on_injection INTEGER NOT NULL DEFAULT 1,
      allowed_tools_json TEXT NOT NULL,
      blocked_tools_json TEXT NOT NULL,
      upstream_url TEXT,
      daily_token_budget INTEGER NOT NULL DEFAULT 1000000,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS usage_counters (
      key_id TEXT NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
      day_key TEXT NOT NULL,
      request_count INTEGER NOT NULL DEFAULT 0,
      token_count INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (key_id, day_key)
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      id TEXT NOT NULL UNIQUE,
      org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
      actor_type TEXT NOT NULL,
      actor_id TEXT NOT NULL,
      event_type TEXT NOT NULL,
      action TEXT NOT NULL,
      decision TEXT NOT NULL,
      risk_score INTEGER NOT NULL DEFAULT 0,
      findings_json TEXT NOT NULL,
      metadata_json TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_audit_org_seq ON audit_logs(org_id, seq DESC);
    CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

    CREATE TABLE IF NOT EXISTS audit_checkpoints (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
      seq_through INTEGER NOT NULL,
      total_entries INTEGER NOT NULL,
      head_hash TEXT NOT NULL,
      signature TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS rate_limit_windows (
      bucket_key TEXT NOT NULL,
      window_minute INTEGER NOT NULL,
      request_count INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (bucket_key, window_minute)
    );

    CREATE TABLE IF NOT EXISTS stripe_webhook_events (
      event_id TEXT PRIMARY KEY,
      event_type TEXT NOT NULL,
      org_id TEXT,
      processed_at TEXT NOT NULL
    );
  `);
  return db;
}
