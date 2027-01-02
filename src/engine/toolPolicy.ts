import dns from 'node:dns/promises';
import net from 'node:net';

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
  inspectedOnly: true;
  violations: ToolPolicyViolation[];
  riskScore: number;
}

export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string; family: number }>>;

const defaultDnsLookup: DnsLookupFn = async (hostname: string) => {
  const results = await dns.lookup(hostname, { all: true, verbatim: true });
  return results.map((r) => ({ address: r.address, family: r.family }));
};

const DANGEROUS_SQL = /\b(?:DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE|ALTER\s+TABLE|XP_CMDSHELL|INTO\s+OUTFILE|UNION\s+SELECT)\b/i;
const DANGEROUS_SHELL = /(?:rm\s+-rf|curl\s+[^|]+\|\s*(?:sh|bash)|powershell\s+-e(?:nc)?|;\s*(?:rm|cat|wget|curl|nc)\b|\$\(|`[^`]+`)/i;
const VALID_TOOL_NAME = /^[a-zA-Z0-9_.:-]{1,64}$/;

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

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const oct = Number(part);
    if (oct < 0 || oct > 255) return null;
    num = (num << 8) | oct;
  }
  return num >>> 0;
}

export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp.trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  const family = net.isIP(ip);
  if (family === 0) return true; // Fail closed on unrecognized IP

  if (family === 4) {
    const n = ipv4ToInt(ip);
    if (n === null) return true;
    const inRange = (cidrBase: number, maskBits: number) => {
      const mask = maskBits === 0 ? 0 : (~0 << (32 - maskBits)) >>> 0;
      return (n & mask) === (cidrBase & mask);
    };
    return (
      inRange(0x00000000, 8) || // 0.0.0.0/8 ("this network")
      inRange(0x0a000000, 8) || // 10.0.0.0/8 (RFC1918)
      inRange(0x64400000, 10) || // 100.64.0.0/10 (CGNAT)
      inRange(0x7f000000, 8) || // 127.0.0.0/8 (loopback)
      inRange(0xa9fe0000, 16) || // 169.254.0.0/16 (link-local & cloud metadata)
      inRange(0xac100000, 12) || // 172.16.0.0/12 (RFC1918)
      inRange(0xc0000000, 24) || // 192.0.0.0/24 (IETF protocol)
      inRange(0xc0000200, 24) || // 192.0.2.0/24 (TEST-NET-1)
      inRange(0xc0a80000, 16) || // 192.168.0.0/16 (RFC1918)
      inRange(0xc6120000, 15) || // 198.18.0.0/15 (benchmarking)
      inRange(0xc6336400, 24) || // 198.51.100.0/24 (TEST-NET-2)
      inRange(0xcb007100, 24) || // 203.0.113.0/24 (TEST-NET-3)
      inRange(0xe0000000, 4) || // 224.0.0.0/4 (multicast)
      inRange(0xf0000000, 4) // 240.0.0.0/4 (reserved/broadcast)
    );
  }

  // IPv6 checks
  if (ip === '::' || ip === '::1') return true;
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice('::ffff:'.length);
    if (net.isIPv4(mapped)) return isPrivateOrReservedIp(mapped);
    // Hex form e.g. ::ffff:7f00:0001
    const hexParts = mapped.split(':');
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (Number.isFinite(hi) && Number.isFinite(lo)) {
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPrivateOrReservedIp(ipv4);
      }
    }
    return true;
  }
  if (/^fe[89ab][0-9a-f]:/i.test(ip)) return true; // fe80::/10 link-local
  if (/^f[cd][0-9a-f]{2}:/i.test(ip)) return true; // fc00::/7 ULA
  if (/^ff[0-9a-f]{2}:/i.test(ip)) return true; // ff00::/8 multicast
  return false;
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
  if (parsed.username || parsed.password) {
    return 'Embedded URL credentials are disallowed';
  }
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!hostname || hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.internal')) {
    return `Blocked SSRF target host: ${hostname || '(empty)'}`;
  }
  if (net.isIP(hostname) !== 0 && isPrivateOrReservedIp(hostname)) {
    return `Blocked private/reserved IP: ${hostname}`;
  }
  return null;
}

export async function validateDestinationUrlWithDns(
  rawUrl: string,
  lookupFn: DnsLookupFn = defaultDnsLookup
): Promise<{ safe: true; url: URL; resolvedIps: string[] } | { safe: false; reason: string }> {
  const staticErr = isUnsafeSsrfUrl(rawUrl);
  if (staticErr) {
    return { safe: false, reason: staticErr };
  }

  const parsed = new URL(rawUrl);
  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();

  if (net.isIP(hostname) !== 0) {
    if (isPrivateOrReservedIp(hostname)) {
      return { safe: false, reason: `Blocked private/reserved IP: ${hostname}` };
    }
    return { safe: true, url: parsed, resolvedIps: [hostname] };
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await lookupFn(hostname);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'DNS lookup failed';
    return { safe: false, reason: `Fail-closed DNS error for ${hostname}: ${msg}` };
  }

  if (!records || records.length === 0) {
    return { safe: false, reason: `Fail-closed: DNS returned no addresses for ${hostname}` };
  }

  const resolvedIps: string[] = [];
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      return { safe: false, reason: `Blocked DNS resolution to private/reserved IP (${rec.address}) for ${hostname}` };
    }
    resolvedIps.push(rec.address);
  }

  return { safe: true, url: parsed, resolvedIps };
}

export async function fetchWithSsrfGuard(
  rawUrl: string,
  init: RequestInit,
  options?: { lookupFn?: DnsLookupFn; maxRedirects?: number }
): Promise<Response> {
  const lookupFn = options?.lookupFn ?? defaultDnsLookup;
  const maxRedirects = options?.maxRedirects ?? 0; // Default: disallow redirects on upstream LLM calls
  let currentUrl = rawUrl;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const check = await validateDestinationUrlWithDns(currentUrl, lookupFn);
    if (!check.safe) {
      throw Object.assign(new Error(`SSRF guard blocked request: ${check.reason}`), { statusCode: 403 });
    }

    const res = await fetch(check.url.toString(), {
      ...init,
      redirect: 'manual',
    });

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location || hop >= maxRedirects) {
        throw Object.assign(new Error(`Upstream redirect (HTTP ${res.status}) blocked by SSRF guard`), {
          statusCode: 502,
        });
      }
      currentUrl = new URL(location, check.url).toString();
      continue;
    }

    return res;
  }

  throw Object.assign(new Error('Too many redirects blocked by SSRF guard'), { statusCode: 502 });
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
    if (!VALID_TOOL_NAME.test(name)) {
      violations.push({
        toolName: String(name).slice(0, 64),
        rule: 'INVALID_TOOL_NAME',
        severity: 'critical',
        reason: 'Tool name contains invalid characters or exceeds length limit',
      });
      continue;
    }

    if (call.arguments === null || typeof call.arguments !== 'object' || Array.isArray(call.arguments)) {
      violations.push({
        toolName: name,
        rule: 'INVALID_TOOL_ARGUMENTS',
        severity: 'high',
        reason: `Tool "${name}" arguments must be a JSON object`,
      });
      continue;
    }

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
      const urlMatches = arg.match(/(?:https?|file|gopher|ftp|dict):\/\/[^\s"']+/gi) ?? [];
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
    inspectedOnly: true,
    violations,
    riskScore: violations.length > 0 ? 90 : 0,
  };
}
