import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

export interface AppConfig {
  port: number;
  host: string;
  dbPath: string;
  publicDir: string;
  maxBodyBytes: number;
  sessionTtlMs: number;
  loginMaxAttempts: number;
  loginLockoutMs: number;
  cookieSecure: boolean;
  upstreamTimeoutMs: number;
}

export function loadConfig(): AppConfig {
  const port = Number(process.env.AEGIS_PORT ?? '8787');
  return {
    port: Number.isFinite(port) && port > 0 && port < 65536 ? port : 8787,
    host: process.env.AEGIS_HOST ?? '127.0.0.1',
    dbPath: process.env.AEGIS_DB_PATH ?? path.join(ROOT_DIR, 'data', 'aegisgate.db'),
    publicDir: path.join(ROOT_DIR, 'public'),
    maxBodyBytes: 256 * 1024, // 256 KB strict limit to prevent DoS
    sessionTtlMs: 12 * 60 * 60 * 1000, // 12 hours
    loginMaxAttempts: 5,
    loginLockoutMs: 15 * 60 * 1000, // 15 minutes
    cookieSecure: process.env.AEGIS_COOKIE_SECURE === 'true',
    upstreamTimeoutMs: 15000,
  };
}
