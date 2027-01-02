export interface StructuredLogEntry {
  ts: string;
  level: 'info' | 'warn' | 'error';
  event: string;
  correlationId?: string;
  method?: string;
  path?: string;
  status?: number;
  latencyMs?: number;
  orgId?: string;
  decision?: string;
  riskScore?: number;
  detail?: string;
}

export function logStructured(entry: Omit<StructuredLogEntry, 'ts'>): void {
  if (process.env.CIPHRA_SILENCE_LOGS === 'true') return;
  const line: StructuredLogEntry = {
    ts: new Date().toISOString(),
    ...entry,
  };
  process.stdout.write(`${JSON.stringify(line)}\n`);
}
