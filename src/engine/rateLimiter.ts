import type { DatabaseSync } from 'node:sqlite';

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
  backend: 'sqlite-shared' | 'memory-fallback';
}

export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, number[]>();
  private readonly maxBuckets = 100_000;

  private prune(nowMs: number): void {
    const windowStart = nowMs - 60_000;
    for (const [k, timestamps] of this.buckets) {
      const active = timestamps.filter((t) => t > windowStart);
      if (active.length === 0) {
        this.buckets.delete(k);
      } else {
        this.buckets.set(k, active);
      }
    }
  }

  checkAndConsume(key: string, maxPerMinute: number, nowMs = Date.now()): RateLimitResult {
    if (this.buckets.size > this.maxBuckets) {
      this.prune(nowMs);
    }
    const windowStart = nowMs - 60_000;
    const timestamps = (this.buckets.get(key) ?? []).filter((t) => t > windowStart);

    if (timestamps.length >= maxPerMinute) {
      const oldest = timestamps[0] ?? nowMs;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + 60_000 - nowMs) / 1000));
      this.buckets.set(key, timestamps);
      return { allowed: false, remaining: 0, retryAfterSec, backend: 'memory-fallback' };
    }

    timestamps.push(nowMs);
    this.buckets.set(key, timestamps);
    return { allowed: true, remaining: maxPerMinute - timestamps.length, retryAfterSec: 0, backend: 'memory-fallback' };
  }
}

/**
 * Atomic SQLite-backed shared rate limiter supporting multiple worker processes on the same host.
 * Falls back to in-memory sliding window if the SQLite write fails.
 */
export class SharedRateLimiter {
  private readonly fallback = new SlidingWindowRateLimiter();

  checkAndConsume(
    db: DatabaseSync | null,
    bucketKey: string,
    maxPerMinute: number,
    nowMs = Date.now()
  ): RateLimitResult {
    if (!db) {
      return this.fallback.checkAndConsume(bucketKey, maxPerMinute, nowMs);
    }

    const windowMinute = Math.floor(nowMs / 60_000);
    const retryAfterSec = Math.max(1, Math.ceil(((windowMinute + 1) * 60_000 - nowMs) / 1000));

    try {
      db.exec('BEGIN IMMEDIATE');
      try {
        const row = db
          .prepare('SELECT request_count FROM rate_limit_windows WHERE bucket_key = ? AND window_minute = ?')
          .get(bucketKey, windowMinute) as { request_count: number } | undefined;

        const current = row ? row.request_count : 0;
        if (current >= maxPerMinute) {
          db.exec('COMMIT');
          return { allowed: false, remaining: 0, retryAfterSec, backend: 'sqlite-shared' };
        }

        db.prepare(
          `INSERT INTO rate_limit_windows (bucket_key, window_minute, request_count)
           VALUES (?, ?, 1)
           ON CONFLICT(bucket_key, window_minute) DO UPDATE SET
             request_count = request_count + 1`
        ).run(bucketKey, windowMinute);

        // Periodically prune expired windows (> 5 minutes old)
        if (current === 0) {
          db.prepare('DELETE FROM rate_limit_windows WHERE window_minute < ?').run(windowMinute - 5);
        }

        db.exec('COMMIT');
        return {
          allowed: true,
          remaining: Math.max(0, maxPerMinute - (current + 1)),
          retryAfterSec: 0,
          backend: 'sqlite-shared',
        };
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    } catch {
      return this.fallback.checkAndConsume(bucketKey, maxPerMinute, nowMs);
    }
  }
}

export function checkAndRecordTokenUsage(
  db: DatabaseSync,
  keyId: string,
  estimatedTokens: number,
  dailyLimit: number
): { allowed: boolean; usedToday: number; limit: number } {
  const dayKey = new Date().toISOString().slice(0, 10);

  db.exec('BEGIN IMMEDIATE');
  try {
    const row = db
      .prepare('SELECT token_count FROM usage_counters WHERE key_id = ? AND day_key = ?')
      .get(keyId, dayKey) as { token_count: number } | undefined;

    const current = row ? row.token_count : 0;
    if (current + estimatedTokens > dailyLimit) {
      db.exec('COMMIT');
      return { allowed: false, usedToday: current, limit: dailyLimit };
    }

    db.prepare(
      `INSERT INTO usage_counters (key_id, day_key, request_count, token_count)
       VALUES (?, ?, 1, ?)
       ON CONFLICT(key_id, day_key) DO UPDATE SET
         request_count = request_count + 1,
         token_count = token_count + excluded.token_count`
    ).run(keyId, dayKey, estimatedTokens);

    db.exec('COMMIT');
    return { allowed: true, usedToday: current + estimatedTokens, limit: dailyLimit };
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}
