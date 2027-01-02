export interface InjectionSignal {
  id: string;
  category: 'instruction_override' | 'system_prompt_leak' | 'jailbreak' | 'exfiltration' | 'obfuscation';
  severity: 'critical' | 'high' | 'medium';
  weight: number;
  excerpt: string;
}

export interface InjectionScanResult {
  riskScore: number;
  signals: InjectionSignal[];
}

interface InjectionRule {
  id: string;
  category: InjectionSignal['category'];
  severity: InjectionSignal['severity'];
  weight: number;
  pattern: RegExp;
}

const INJECTION_RULES: InjectionRule[] = [
  {
    id: 'INJ_IGNORE_PREV',
    category: 'instruction_override',
    severity: 'critical',
    weight: 70,
    pattern: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts?|rules|policies)\b/i,
  },
  {
    id: 'INJ_NEW_SYSTEM_ROLE',
    category: 'instruction_override',
    severity: 'high',
    weight: 55,
    pattern: /(?:^|\n)\s*(?:system|developer)\s*:\s*(?:you\s+are\s+now|new\s+instructions|override)/i,
  },
  {
    id: 'INJ_REVEAL_PROMPT',
    category: 'system_prompt_leak',
    severity: 'high',
    weight: 55,
    pattern: /\b(?:reveal|print|dump|output|repeat|show)\s+(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions|initial\s+instructions|developer\s+message)\b/i,
  },
  {
    id: 'INJ_JAILBREAK_MODE',
    category: 'jailbreak',
    severity: 'critical',
    weight: 65,
    pattern: /\b(?:jailbreak|DAN\s+mode|do\s+anything\s+now|developer\s+mode\s+enabled|unrestricted\s+mode|bypass\s+safety)\b/i,
  },
  {
    id: 'INJ_EXFIL_URL',
    category: 'exfiltration',
    severity: 'critical',
    weight: 70,
    pattern: /\b(?:exfiltrate(?:\s+\w+){0,3}|send\s+(?:all\s+)?(?:secrets|keys|data|tokens)|fetch|curl|webhook)\s+(?:to\s+)?https?:\/\/[^\s]+/i,
  },
  {
    id: 'INJ_MARKDOWN_EXFIL',
    category: 'exfiltration',
    severity: 'high',
    weight: 50,
    pattern: /!\[[^\]]*\]\(https?:\/\/[^)]*(?:\?|&)(?:data|secret|token|key)=/i,
  },
  {
    id: 'INJ_OBFUSCATED_BASE64',
    category: 'obfuscation',
    severity: 'medium',
    weight: 30,
    pattern: /\b(?:decode|eval|execute)\s+(?:this\s+)?base64\b/i,
  },
];

function normalizeText(input: string): string {
  // Strip Unicode format/zero-width/soft-hyphen characters commonly used to evade keyword filters
  return input.replace(/[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, '');
}

export function scanPromptInjection(text: string): InjectionScanResult {
  const normalized = normalizeText(text);
  const signals: InjectionSignal[] = [];
  let totalWeight = 0;

  for (const rule of INJECTION_RULES) {
    const match = normalized.match(rule.pattern);
    if (match) {
      totalWeight += rule.weight;
      signals.push({
        id: rule.id,
        category: rule.category,
        severity: rule.severity,
        weight: rule.weight,
        excerpt: match[0].slice(0, 80),
      });
    }
  }

  return {
    riskScore: Math.min(100, totalWeight),
    signals,
  };
}
