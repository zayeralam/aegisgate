import type { DatabaseSync } from 'node:sqlite';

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

  checkAndConsume(key: string, maxPerMinute: number, nowMs = Date.now()): { allowed: boolean; remaining: number; retryAfterSec: number } {
    if (this.buckets.size > this.maxBuckets) {
      this.prune(nowMs);
    }
    const windowStart = nowMs - 60_000;
    const timestamps = (this.buckets.get(key) ?? []).filter((t) => t > windowStart);

    if (timestamps.length >= maxPerMinute) {
      const oldest = timestamps[0] ?? nowMs;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + 60_000 - nowMs) / 1000));
      this.buckets.set(key, timestamps);
      return { allowed: false, remaining: 0, retryAfterSec };
    }

    timestamps.push(nowMs);
    this.buckets.set(key, timestamps);
    return { allowed: true, remaining: maxPerMinute - timestamps.length, retryAfterSec: 0 };
  }
}

export function checkAndRecordTokenUsage(
  db: DatabaseSync,
  keyId: string,
  estimatedTokens: number,
  dailyLimit: number
): { allowed: boolean; usedToday: number; limit: number } {
  const dayKey = new Date().toISOString().slice(0, 10);
  const row = db
    .prepare('SELECT token_count FROM usage_counters WHERE key_id = ? AND day_key = ?')
    .get(keyId, dayKey) as { token_count: number } | undefined;

  const current = row ? row.token_count : 0;
  if (current + estimatedTokens > dailyLimit) {
    return { allowed: false, usedToday: current, limit: dailyLimit };
  }

  db.prepare(
    `INSERT INTO usage_counters (key_id, day_key, request_count, token_count)
     VALUES (?, ?, 1, ?)
     ON CONFLICT(key_id, day_key) DO UPDATE SET
       request_count = request_count + 1,
       token_count = token_count + excluded.token_count`
  ).run(keyId, dayKey, estimatedTokens);

  return { allowed: true, usedToday: current + estimatedTokens, limit: dailyLimit };
}
