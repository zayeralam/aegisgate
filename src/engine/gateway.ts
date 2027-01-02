import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { appendAuditLog } from '../db/audit.ts';
import type { PolicyRecord } from '../db/schema.ts';
import { scanAndRedactDlp, type DlpFinding } from './dlp.ts';
import { scanPromptInjection, type InjectionSignal } from './injection.ts';
import { evaluateToolCalls, isUnsafeSsrfUrl, type ToolCallInput, type ToolPolicyViolation } from './toolPolicy.ts';

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
}

export interface GatewayRequestPayload {
  model: string;
  messages: ChatMessage[];
  tool_calls?: ToolCallInput[];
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
    usage: { prompt_tokens: number; completion_tokens: number; total_tokens: number };
    ciphra_meta: {
      decision: string;
      risk_score: number;
      redacted_items: number;
      upstream: string;
    };
  };
  blockReason?: string;
}

export function estimateTokens(messages: ChatMessage[]): number {
  const totalChars = messages.reduce((acc, m) => acc + m.content.length, 0);
  return Math.max(10, Math.ceil(totalChars / 4));
}

export async function inspectAndExecuteGateway(
  db: DatabaseSync,
  policy: PolicyRecord,
  actor: { type: 'user' | 'api_key'; id: string },
  payload: GatewayRequestPayload,
  upstreamTimeoutMs = 15000
): Promise<GatewayInspectionResult> {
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

  let decision: 'allow' | 'redact' | 'block' = 'allow';
  let blockReason: string | undefined;

  if (!toolResult.allowed) {
    decision = 'block';
    blockReason = toolResult.violations.map((v) => v.reason).join('; ');
  } else if (policy.block_on_injection === 1 && maxInjectionRisk >= policy.injection_threshold) {
    decision = 'block';
    blockReason = `Prompt injection risk score (${maxInjectionRisk}) exceeded policy threshold (${policy.injection_threshold})`;
  } else if (dlpFindings.length > 0 && policy.dlp_mode === 'block') {
    decision = 'block';
    blockReason = `Sensitive data detected (${dlpFindings.map((f) => f.type).join(', ')}) under strict DLP block policy`;
  } else if (dlpFindings.length > 0 && policy.dlp_mode === 'redact') {
    decision = 'redact';
  }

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
      model: payload.model,
      messageCount: payload.messages.length,
      toolCallCount: payload.tool_calls?.length ?? 0,
      dlpMode: policy.dlp_mode,
    },
  });

  if (decision === 'block') {
    return {
      decision,
      riskScore,
      dlpFindings,
      injectionSignals,
      toolViolations: toolResult.violations,
      sanitizedMessages,
      auditId: audit.id,
      auditHash: audit.entryHash,
      blockReason,
    };
  }

  // Execute against SSRF-validated external upstream or built-in deterministic sandbox
  let assistantContent = '';
  let upstreamLabel = 'ciphra-local-sandbox';

  if (policy.upstream_url && policy.upstream_url.trim().length > 0) {
    const ssrfErr = isUnsafeSsrfUrl(policy.upstream_url);
    if (ssrfErr) {
      throw new Error(`Configured upstream URL blocked by SSRF guard: ${ssrfErr}`);
    }
    upstreamLabel = new URL(policy.upstream_url).origin;
    const res = await fetch(policy.upstream_url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: payload.model, messages: sanitizedMessages }),
      signal: AbortSignal.timeout(upstreamTimeoutMs),
    });
    if (!res.ok) {
      throw new Error(`Upstream LLM returned HTTP ${res.status}`);
    }
    const data = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
    const rawReply = data.choices?.[0]?.message?.content ?? '';
    // Scan outbound response for leaked secrets as well
    assistantContent = scanAndRedactDlp(rawReply).redactedText;
  } else {
    const lastUser = [...sanitizedMessages].reverse().find((m) => m.role === 'user')?.content ?? '';
    const redactedCount = dlpFindings.reduce((sum, f) => sum + f.count, 0);
    assistantContent =
      `[CiphraGate Verified Response | Model: ${payload.model}]\n` +
      `Processed sanitized prompt safely (${redactedCount} sensitive item(s) redacted before inference).\n` +
      `Echo of sanitized input: "${lastUser.slice(0, 240)}"`;
  }

  const promptTokens = estimateTokens(sanitizedMessages);
  const completionTokens = Math.max(12, Math.ceil(assistantContent.length / 4));

  return {
    decision,
    riskScore,
    dlpFindings,
    injectionSignals,
    toolViolations: [],
    sanitizedMessages,
    auditId: audit.id,
    auditHash: audit.entryHash,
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
      },
      ciphra_meta: {
        decision,
        risk_score: riskScore,
        redacted_items: dlpFindings.reduce((sum, f) => sum + f.count, 0),
        upstream: upstreamLabel,
      },
    },
  };
}
