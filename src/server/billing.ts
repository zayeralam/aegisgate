import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { appendAuditLog } from '../db/audit.ts';

export type PlanTier = 'starter' | 'pro' | 'enterprise';

export interface PlanDefinition {
  id: PlanTier;
  name: string;
  priceMonthlyUsd: number;
  dailyTokenBudget: number;
  rpmLimit: number;
  features: string[];
}

export const PLANS: Record<PlanTier, PlanDefinition> = {
  starter: {
    id: 'starter',
    name: 'Starter',
    priceMonthlyUsd: 0,
    dailyTokenBudget: 100_000,
    rpmLimit: 30,
    features: ['100K tokens/day', 'DLP + Prompt Injection Firewall', 'SHA-256 Audit Chain'],
  },
  pro: {
    id: 'pro',
    name: 'Pro',
    priceMonthlyUsd: 499,
    dailyTokenBudget: 5_000_000,
    rpmLimit: 300,
    features: ['5M tokens/day', 'Tool-Call & SSRF Policy Guard', '300 RPM per API key', 'Custom Upstream LLM'],
  },
  enterprise: {
    id: 'enterprise',
    name: 'Enterprise',
    priceMonthlyUsd: 2499,
    dailyTokenBudget: 50_000_000,
    rpmLimit: 2000,
    features: ['50M tokens/day', '2,000 RPM per API key', 'RBAC & SOC 2 Audit Export', 'Dedicated SLA'],
  },
};

export function verifyStripeWebhookSignature(
  rawBody: string,
  signatureHeader: string | undefined,
  webhookSecret: string,
  nowSec = Math.floor(Date.now() / 1000)
): boolean {
  if (!signatureHeader || !webhookSecret) return false;

  let timestampStr = '';
  const v1Signatures: string[] = [];

  for (const part of signatureHeader.split(',')) {
    const [k, v] = part.split('=', 2);
    if (k === 't' && v) timestampStr = v.trim();
    if (k === 'v1' && v) v1Signatures.push(v.trim());
  }

  const timestamp = Number(timestampStr);
  if (!Number.isFinite(timestamp) || v1Signatures.length === 0) return false;

  // Reject replay attacks outside a 5-minute tolerance window
  if (Math.abs(nowSec - timestamp) > 300) return false;

  const expected = crypto
    .createHmac('sha256', webhookSecret)
    .update(`${timestampStr}.${rawBody}`, 'utf8')
    .digest('hex');

  const expectedBuf = Buffer.from(expected, 'hex');
  return v1Signatures.some((sig) => {
    try {
      const sigBuf = Buffer.from(sig, 'hex');
      return sigBuf.length === expectedBuf.length && crypto.timingSafeEqual(sigBuf, expectedBuf);
    } catch {
      return false;
    }
  });
}

export async function createStripeCheckoutSession(params: {
  stripeSecretKey: string;
  orgId: string;
  orgName: string;
  customerEmail: string;
  plan: PlanTier;
  successUrl: string;
  cancelUrl: string;
}): Promise<{ id: string; url: string }> {
  const planDef = PLANS[params.plan];
  if (!planDef || planDef.priceMonthlyUsd <= 0) {
    throw Object.assign(new Error('Paid plan (pro or enterprise) is required for checkout'), { statusCode: 400 });
  }

  const form = new URLSearchParams();
  form.set('mode', 'subscription');
  form.set('success_url', params.successUrl);
  form.set('cancel_url', params.cancelUrl);
  form.set('customer_email', params.customerEmail);
  form.set('client_reference_id', params.orgId);
  form.set('metadata[org_id]', params.orgId);
  form.set('metadata[plan]', params.plan);
  form.set('line_items[0][quantity]', '1');
  form.set('line_items[0][price_data][currency]', 'usd');
  form.set('line_items[0][price_data][unit_amount]', String(planDef.priceMonthlyUsd * 100));
  form.set('line_items[0][price_data][recurring][interval]', 'month');
  form.set('line_items[0][price_data][product_data][name]', `CiphraGate ${planDef.name} (${params.orgName})`);

  const res = await fetch('https://api.stripe.com/v1/checkout/sessions', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${params.stripeSecretKey}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: form.toString(),
    signal: AbortSignal.timeout(15000),
  });

  const data = (await res.json()) as { id?: string; url?: string; error?: { message?: string } };
  if (!res.ok || !data.id || !data.url) {
    throw Object.assign(new Error(data.error?.message ?? `Stripe API error (HTTP ${res.status})`), {
      statusCode: 502,
    });
  }
  return { id: data.id, url: data.url };
}

export function recordWebhookEventIfNew(
  db: DatabaseSync,
  eventId: string,
  eventType: string,
  orgId: string | null
): boolean {
  const res = db
    .prepare(
      `INSERT OR IGNORE INTO stripe_webhook_events (event_id, event_type, org_id, processed_at)
       VALUES (?, ?, ?, ?)`
    )
    .run(eventId, eventType, orgId, new Date().toISOString());
  return Number(res.changes) > 0;
}

export function applySubscriptionUpgrade(
  db: DatabaseSync,
  orgId: string,
  plan: PlanTier,
  actorId: string,
  stripeRef: string
): void {
  const planDef = PLANS[plan];
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare('UPDATE orgs SET plan = ? WHERE id = ?').run(plan, orgId);
    db.prepare('UPDATE policies SET daily_token_budget = ?, updated_at = ? WHERE org_id = ?').run(
      planDef.dailyTokenBudget,
      new Date().toISOString(),
      orgId
    );
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  appendAuditLog(db, {
    orgId,
    actorType: 'system',
    actorId,
    eventType: 'policy.update',
    action: `BILLING_PLAN_UPGRADED (${plan})`,
    decision: 'info',
    riskScore: 0,
    findings: [],
    metadata: { plan, dailyTokenBudget: planDef.dailyTokenBudget, stripeRef },
  });
}
