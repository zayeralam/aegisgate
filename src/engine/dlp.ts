export type FindingSeverity = 'critical' | 'high' | 'medium';

export interface DlpFinding {
  type: string;
  severity: FindingSeverity;
  count: number;
  maskedPreview: string;
}

export interface DlpScanResult {
  findings: DlpFinding[];
  redactedText: string;
  hasCritical: boolean;
  riskScore: number;
}

interface DlpRule {
  type: string;
  severity: FindingSeverity;
  weight: number;
  regex: RegExp;
  validate?: (match: string) => boolean;
}

function luhnCheck(raw: string): boolean {
  const digits = raw.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

function maskValue(val: string): string {
  const trimmed = val.trim();
  if (trimmed.length <= 8) return '****';
  return `${trimmed.slice(0, 4)}****${trimmed.slice(-4)}`;
}

const DLP_RULES: DlpRule[] = [
  {
    type: 'PEM_PRIVATE_KEY',
    severity: 'critical',
    weight: 95,
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
  },
  {
    type: 'AWS_ACCESS_KEY',
    severity: 'critical',
    weight: 90,
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    type: 'STRIPE_SECRET_KEY',
    severity: 'critical',
    weight: 90,
    regex: /\bsk_(?:live|test)_[0-9a-zA-Z]{16,}\b/g,
  },
  {
    type: 'OPENAI_API_KEY',
    severity: 'critical',
    weight: 90,
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/g,
  },
  {
    type: 'GITHUB_TOKEN',
    severity: 'critical',
    weight: 90,
    regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  },
  {
    type: 'JWT_TOKEN',
    severity: 'high',
    weight: 60,
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    type: 'CREDIT_CARD',
    severity: 'critical',
    weight: 85,
    regex: /\b(?:\d[ -]*?){13,19}\b/g,
    validate: luhnCheck,
  },
  {
    type: 'US_SSN',
    severity: 'critical',
    weight: 85,
    regex: /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
  },
  {
    type: 'IN_PAN',
    severity: 'high',
    weight: 65,
    regex: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g,
  },
  {
    type: 'IN_AADHAAR',
    severity: 'high',
    weight: 65,
    regex: /(?<![\d-])[2-9]{1}[0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}(?![\d-])/g,
  },
  {
    type: 'EMAIL_ADDRESS',
    severity: 'medium',
    weight: 25,
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
];

export function scanAndRedactDlp(text: string): DlpScanResult {
  let redactedText = text;
  const findingsMap = new Map<string, DlpFinding>();
  let maxWeight = 0;
  let hasCritical = false;

  for (const rule of DLP_RULES) {
    let counter = 0;
    const regex = new RegExp(rule.regex.source, rule.regex.flags);
    redactedText = redactedText.replace(regex, (match) => {
      if (rule.validate && !rule.validate(match)) {
        return match;
      }
      counter += 1;
      if (rule.severity === 'critical') hasCritical = true;
      if (rule.weight > maxWeight) maxWeight = rule.weight;

      const existing = findingsMap.get(rule.type);
      if (existing) {
        existing.count += 1;
      } else {
        findingsMap.set(rule.type, {
          type: rule.type,
          severity: rule.severity,
          count: 1,
          maskedPreview: maskValue(match),
        });
      }
      return `[REDACTED:${rule.type}:${counter}]`;
    });
  }

  return {
    findings: Array.from(findingsMap.values()),
    redactedText,
    hasCritical,
    riskScore: maxWeight,
  };
}
