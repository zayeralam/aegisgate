export interface ToolCallInput {
  name: string;
  arguments: Record<string, unknown>;
}

export interface ToolPolicyViolation {
  toolName: string;
  rule: string;
  severity: 'critical' | 'high';
  reason: string;
}

export interface ToolPolicyResult {
  allowed: boolean;
  violations: ToolPolicyViolation[];
  riskScore: number;
}

const PRIVATE_OR_METADATA_HOST =
  /^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|0|::|::1|::ffff:.*|fe[89ab][0-9a-f]:.*|f[cd][0-9a-f]{2}:.*|169\.254\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)$/i;

const DANGEROUS_SQL = /\b(?:DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE|ALTER\s+TABLE|XP_CMDSHELL|INTO\s+OUTFILE|UNION\s+SELECT)\b/i;
const DANGEROUS_SHELL = /(?:rm\s+-rf|curl\s+[^|]+\|\s*(?:sh|bash)|powershell\s+-e(?:nc)?|;\s*(?:rm|cat|wget|curl|nc)\b|\$\(|`[^`]+`)/i;

function extractStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) extractStrings(item, out);
  } else if (value !== null && typeof value === 'object') {
    for (const v of Object.values(value)) extractStrings(v, out);
  }
  return out;
}

export function isUnsafeSsrfUrl(rawUrl: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return 'Invalid URL format';
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return `Disallowed URL scheme: ${parsed.protocol}`;
  }
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '');
  if (PRIVATE_OR_METADATA_HOST.test(hostname)) {
    return `Blocked SSRF target host: ${hostname}`;
  }
  return null;
}

export function evaluateToolCalls(
  toolCalls: ToolCallInput[],
  allowedTools: string[],
  blockedTools: string[]
): ToolPolicyResult {
  const violations: ToolPolicyViolation[] = [];
  const allowedSet = new Set(allowedTools);
  const blockedSet = new Set(blockedTools);

  for (const call of toolCalls) {
    const name = call.name;
    if (blockedSet.has(name)) {
      violations.push({
        toolName: name,
        rule: 'TOOL_DENYLIST',
        severity: 'critical',
        reason: `Tool "${name}" is explicitly blocked by organization policy`,
      });
      continue;
    }

    if (allowedSet.size > 0 && !allowedSet.has(name)) {
      violations.push({
        toolName: name,
        rule: 'TOOL_NOT_ALLOWLISTED',
        severity: 'high',
        reason: `Tool "${name}" is not in the organization allowlist`,
      });
      continue;
    }

    const stringArgs = extractStrings(call.arguments);
    for (const arg of stringArgs) {
      if (DANGEROUS_SQL.test(arg)) {
        violations.push({
          toolName: name,
          rule: 'SQL_DESTRUCTIVE_OR_INJECTION',
          severity: 'critical',
          reason: 'Dangerous SQL statement detected in tool arguments',
        });
      }
      if (DANGEROUS_SHELL.test(arg)) {
        violations.push({
          toolName: name,
          rule: 'SHELL_RCE_PATTERN',
          severity: 'critical',
          reason: 'Potentially destructive or injected shell command detected in tool arguments',
        });
      }
      const urlMatches = arg.match(/(?:https?|file|gopher):\/\/[^\s"']+/gi) ?? [];
      for (const u of urlMatches) {
        const ssrfReason = isUnsafeSsrfUrl(u);
        if (ssrfReason) {
          violations.push({
            toolName: name,
            rule: 'SSRF_BLOCKED_TARGET',
            severity: 'critical',
            reason: ssrfReason,
          });
        }
      }
    }
  }

  return {
    allowed: violations.length === 0,
    violations,
    riskScore: violations.length > 0 ? 90 : 0,
  };
}
