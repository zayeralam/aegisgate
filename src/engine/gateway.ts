import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { appendAuditLog } from '../db/audit.ts';
import type { PolicyRecord } from '../db/schema.ts';
import { scanAndRedactDlp, type DlpFinding } from './dlp.ts';
import { scanPromptInjection, type InjectionSignal } from './injection.ts';
import {
  evaluateToolCalls,
  fetchWithSsrfGuard,
  type DnsLookupFn,
  type ToolCallInput,
  type ToolPolicyViolation,
} from './toolPolicy.ts';

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
}

export interface GatewayRequestPayload {
  model: string;
  messages: ChatMessage[];
  tool_calls?: ToolCallInput[];
}

export interface GatewayExecutionOptions {
  upstreamTimeoutMs?: number;
  correlationId?: string;
  dnsLookupFn?: DnsLookupFn;
  simulateOnly?: boolean;
}

export interface GatewayInspectionResult {
  decision: 'allow' | 'redact' | 'block';
  riskScore: number;
  dlpFindings: DlpFinding[];
  injectionSignals: InjectionSignal[];
  toolViolations: ToolPolicyViolation[];
  sanitizedMessages: ChatMessage[];
  auditId: string;
  auditHash: string;
  correlationId: string;
  response?: {
    id: string;
    object: 'chat.completion';
    created: number;
    model: string;
    choices: Array<{
      index: number;
      message: { role: 'assistant'; content: string };
      finish_reason: string;
    }>;
    usage: {
      prompt_tokens: number;
      completion_tokens: number;
      total_tokens: number;
      estimated: boolean;
    };
    ciphra_meta: {
      decision: string;
      mode: 'upstream' | 'sandbox' | 'simulation';
      inferred: boolean;
      inspected_tools_only: boolean;
      risk_score: number;
      redacted_items: number;
      upstream: string;
      correlation_id: string;
    };
  };
  blockReason?: string;
}

export function estimateTokens(messages: ChatMessage[]): number {
  const totalChars = messages.reduce((acc, m) => acc + m.content.length, 0);
  return Math.max(10, Math.ceil(totalChars / 4));
}

export function evaluatePolicyDecision(params: {
  policy: PolicyRecord;
  dlpFindings: DlpFinding[];
  maxInjectionRisk: number;
  toolAllowed: boolean;
  toolViolations: ToolPolicyViolation[];
}): { decision: 'allow' | 'redact' | 'block'; blockReason?: string } {
  if (!params.toolAllowed) {
    return {
      decision: 'block',
      blockReason: params.toolViolations.map((v) => v.reason).join('; '),
    };
  }
  if (params.policy.block_on_injection === 1 && params.maxInjectionRisk >= params.policy.injection_threshold) {
    return {
      decision: 'block',
      blockReason: `Prompt injection risk score (${params.maxInjectionRisk}) exceeded policy threshold (${params.policy.injection_threshold})`,
    };
  }
  if (params.dlpFindings.length > 0 && params.policy.dlp_mode === 'block') {
    return {
      decision: 'block',
      blockReason: `Sensitive data detected (${params.dlpFindings.map((f) => f.type).join(', ')}) under strict DLP block policy`,
    };
  }
  if (params.dlpFindings.length > 0 && params.policy.dlp_mode === 'redact') {
    return { decision: 'redact' };
  }
  return { decision: 'allow' };
}

export async function inspectAndExecuteGateway(
  db: DatabaseSync,
  policy: PolicyRecord,
  actor: { type: 'user' | 'api_key'; id: string },
  payload: GatewayRequestPayload,
  optionsOrTimeout: number | GatewayExecutionOptions = 15000
): Promise<GatewayInspectionResult> {
  const opts: GatewayExecutionOptions =
    typeof optionsOrTimeout === 'number' ? { upstreamTimeoutMs: optionsOrTimeout } : optionsOrTimeout;
  const upstreamTimeoutMs = opts.upstreamTimeoutMs ?? 15000;
  const correlationId = opts.correlationId ?? crypto.randomUUID();

  const dlpFindings: DlpFinding[] = [];
  const injectionSignals: InjectionSignal[] = [];
  const sanitizedMessages: ChatMessage[] = [];
  let maxDlpRisk = 0;
  let maxInjectionRisk = 0;

  for (const msg of payload.messages) {
    const dlp = scanAndRedactDlp(msg.content);
    if (dlp.findings.length > 0) {
      dlpFindings.push(...dlp.findings);
      if (dlp.riskScore > maxDlpRisk) maxDlpRisk = dlp.riskScore;
    }

    if (msg.role === 'user' || msg.role === 'tool') {
      const inj = scanPromptInjection(msg.content);
      if (inj.signals.length > 0) {
        injectionSignals.push(...inj.signals);
        if (inj.riskScore > maxInjectionRisk) maxInjectionRisk = inj.riskScore;
      }
    }

    sanitizedMessages.push({
      role: msg.role,
      content: policy.dlp_mode === 'redact' ? dlp.redactedText : msg.content,
    });
  }

  let allowedTools: string[] = [];
  let blockedTools: string[] = [];
  try {
    allowedTools = JSON.parse(policy.allowed_tools_json) as string[];
    blockedTools = JSON.parse(policy.blocked_tools_json) as string[];
  } catch {
    allowedTools = [];
    blockedTools = [];
  }

  const toolResult = evaluateToolCalls(payload.tool_calls ?? [], allowedTools, blockedTools);
  const riskScore = Math.max(maxDlpRisk, maxInjectionRisk, toolResult.riskScore);

  const { decision, blockReason } = evaluatePolicyDecision({
    policy,
    dlpFindings,
    maxInjectionRisk,
    toolAllowed: toolResult.allowed,
    toolViolations: toolResult.violations,
  });

  const findingsForAudit = [
    ...dlpFindings.map((f) => ({ kind: 'dlp', ...f })),
    ...injectionSignals.map((s) => ({ kind: 'injection', ...s })),
    ...toolResult.violations.map((v) => ({ kind: 'tool_policy', ...v })),
  ];

  const audit = appendAuditLog(db, {
    orgId: policy.org_id,
    actorType: actor.type,
    actorId: actor.id,
    eventType: 'gateway.inspect',
    action: `POST /v1/chat/completions (${payload.model})`,
    decision,
    riskScore,
    findings: findingsForAudit,
    metadata: {
      correlationId,
      model: payload.model,
      messageCount: payload.messages.length,
      toolCallCount: payload.tool_calls?.length ?? 0,
      dlpMode: policy.dlp_mode,
      simulateOnly: Boolean(opts.simulateOnly),
    },
  });

  if (decision === 'block' || opts.simulateOnly) {
    return {
      decision,
      riskScore,
      dlpFindings,
      injectionSignals,
      toolViolations: toolResult.violations,
      sanitizedMessages,
      auditId: audit.id,
      auditHash: audit.entryHash,
      correlationId,
      blockReason,
    };
  }

  let assistantContent = '';
  let upstreamLabel = 'ciphra-local-sandbox';
  let mode: 'upstream' | 'sandbox' = 'sandbox';
  let inferred = false;
  let promptTokens = estimateTokens(sanitizedMessages);
  let completionTokens = 0;
  let estimatedUsage = true;

  if (policy.upstream_url && policy.upstream_url.trim().length > 0) {
    const upstreamApiKey = process.env.CIPHRA_UPSTREAM_API_KEY ?? process.env.OPENAI_API_KEY ?? '';
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'X-Correlation-Id': correlationId,
    };
    if (upstreamApiKey) {
      headers.Authorization = `Bearer ${upstreamApiKey}`;
    }

    upstreamLabel = new URL(policy.upstream_url).origin;
    let res: Response;
    try {
      res = await fetchWithSsrfGuard(
        policy.upstream_url,
        {
          method: 'POST',
          headers,
          body: JSON.stringify({ model: payload.model, messages: sanitizedMessages }),
          signal: AbortSignal.timeout(upstreamTimeoutMs),
        },
        { lookupFn: opts.dnsLookupFn, maxRedirects: 0 }
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Upstream connection failed';
      appendAuditLog(db, {
        orgId: policy.org_id,
        actorType: actor.type,
        actorId: actor.id,
        eventType: 'gateway.upstream_error',
        action: `UPSTREAM_ERROR (${upstreamLabel})`,
        decision: 'error',
        riskScore,
        findings: [{ reason: msg }],
        metadata: { correlationId, model: payload.model },
      });
      const isTimeout = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
      const status =
        err && typeof err === 'object' && 'statusCode' in err && typeof (err as { statusCode: unknown }).statusCode === 'number'
          ? (err as { statusCode: number }).statusCode
          : isTimeout
            ? 504
            : 502;
      throw Object.assign(new Error(msg), { statusCode: status });
    }

    if (!res.ok) {
      appendAuditLog(db, {
        orgId: policy.org_id,
        actorType: actor.type,
        actorId: actor.id,
        eventType: 'gateway.upstream_error',
        action: `UPSTREAM_HTTP_${res.status} (${upstreamLabel})`,
        decision: 'error',
        riskScore,
        findings: [{ status: res.status }],
        metadata: { correlationId, model: payload.model },
      });
      throw Object.assign(new Error(`Upstream provider returned HTTP ${res.status}`), { statusCode: 502 });
    }

    let data: {
      choices?: Array<{ message?: { content?: unknown } }>;
      usage?: { prompt_tokens?: unknown; completion_tokens?: unknown };
    };
    try {
      data = (await res.json()) as typeof data;
    } catch {
      throw Object.assign(new Error('Upstream provider returned invalid JSON'), { statusCode: 502 });
    }

    const rawReply = data.choices?.[0]?.message?.content;
    if (typeof rawReply !== 'string') {
      throw Object.assign(new Error('Upstream provider response missing choices[0].message.content'), {
        statusCode: 502,
      });
    }

    assistantContent = scanAndRedactDlp(rawReply).redactedText;
    mode = 'upstream';
    inferred = true;

    if (
      typeof data.usage?.prompt_tokens === 'number' &&
      typeof data.usage?.completion_tokens === 'number'
    ) {
      promptTokens = data.usage.prompt_tokens;
      completionTokens = data.usage.completion_tokens;
      estimatedUsage = false;
    } else {
      completionTokens = Math.max(12, Math.ceil(assistantContent.length / 4));
    }
  } else {
    const lastUser = [...sanitizedMessages].reverse().find((m) => m.role === 'user')?.content ?? '';
    const redactedCount = dlpFindings.reduce((sum, f) => sum + f.count, 0);
    assistantContent =
      `[CiphraGate Local Sandbox — No Upstream LLM Configured | Model: ${payload.model}]\n` +
      `Sanitized prompt inspected (${redactedCount} sensitive item(s) redacted).\n` +
      `Sanitized echo: "${lastUser.slice(0, 240)}"`;
    completionTokens = Math.max(12, Math.ceil(assistantContent.length / 4));
  }

  return {
    decision,
    riskScore,
    dlpFindings,
    injectionSignals,
    toolViolations: [],
    sanitizedMessages,
    auditId: audit.id,
    auditHash: audit.entryHash,
    correlationId,
    response: {
      id: `chatcmpl-${crypto.randomUUID().slice(0, 12)}`,
      object: 'chat.completion',
      created: Math.floor(Date.now() / 1000),
      model: payload.model,
      choices: [
        {
          index: 0,
          message: { role: 'assistant', content: assistantContent },
          finish_reason: 'stop',
        },
      ],
      usage: {
        prompt_tokens: promptTokens,
        completion_tokens: completionTokens,
        total_tokens: promptTokens + completionTokens,
        estimated: estimatedUsage,
      },
      ciphra_meta: {
        decision,
        mode,
        inferred,
        inspected_tools_only: true,
        risk_score: riskScore,
        redacted_items: dlpFindings.reduce((sum, f) => sum + f.count, 0),
        upstream: upstreamLabel,
        correlation_id: correlationId,
      },
    },
  };
}
