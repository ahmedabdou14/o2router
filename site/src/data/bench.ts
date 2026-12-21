// Labels for the micro-benchmark results that scripts/run-bench.mjs writes to bench.json.
import bench from './bench.json';

export { bench };

export interface BenchRow {
  id: string;
  step: string;
  what: string;
  ns: number;
  allocs: string;
}

const STEPS: Record<string, { step: string; what: string }> = {
  EdgeWrap_AllowlistPassthroughPath: { step: 'Edge guard', what: 'Route allowlist, header hardening, trusted proxy and CORS checks' },
  Tracker_AllowAndRecordOutcome: { step: 'Circuit breaker', what: 'Admission check and error and latency update' },
  MemoryStore_AdmitFinish: { step: 'Rate and concurrency admit', what: 'Requests, tokens and in-flight admit, then settle' },
  RegexAnalyzer_AnalyzeCleanPrompt: { step: 'PII scan, clean prompt', what: 'Email, phone, card, IBAN, SSN, key and token patterns' },
  RegexAnalyzer_AnalyzePromptWithPII: { step: 'PII scan, PII present', what: 'Finds and spans an email, IPv4 address and SSN' },
  clean_prompt: { step: 'Secret and injection scan, clean', what: 'Secret scanner plus prompt injection scoring' },
  injection_prompt: { step: 'Secret and injection scan, injection', what: 'Scores an instruction override attempt' },
  secret_bearing_prompt: { step: 'Secret and injection scan, with secrets', what: 'Extracts a token, a database URL and an API key' },
  large_100kb_multipart_prompt: { step: 'Secret and injection scan, 100 KB prompt', what: 'Four 25 KB message parts in one request' },
};

export const BENCH_ROWS: BenchRow[] = Object.entries(STEPS).map(([id, label]) => {
  const c = bench.cases.find((x) => x.id === id);
  if (!c) throw new Error(`bench.json has no case ${id}; rerun scripts/run-bench.mjs`);
  const allocs = c.allocs_min === c.allocs_max ? String(c.allocs_per_op) : `${c.allocs_min} to ${c.allocs_max}`;
  return { id, ...label, ns: c.ns_per_op, allocs };
});

export function benchCase(id: string): BenchRow {
  const row = BENCH_ROWS.find((r) => r.id === id);
  if (!row) throw new Error(`unknown benchmark ${id}`);
  return row;
}

// Below 1000 µs the figure reads in µs, above it in ms.
export function formatDuration(ns: number): string {
  const us = ns / 1000;
  if (us >= 1000) return `${trim(us / 1000)} ms`;
  return `${trim(us)} µs`;
}

function trim(v: number): string {
  if (v >= 100) return String(Math.round(v));
  if (v >= 1) return v.toFixed(1).replace(/\.0$/, '');
  return v.toFixed(2);
}

export const BENCH_DATE = new Date(`${bench.date}T00:00:00Z`).toLocaleDateString('en-US', {
  year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC',
});
