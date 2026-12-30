import fs from 'node:fs';
import { parseArgs, type ParseArgsConfig } from 'node:util';
import { logDigest, parseAuditdLog, type ParsedLog } from '../src/core/auditd';
import { DEFAULT_SCORING, OPERATING_POINTS, type DetectorId, type OperatingPoint } from '../src/core/types';

// Load .env the same way the server does, so CLI runs (e.g. cli:evaluate --llm,
// cli:predict --triage llm) see GEMINI_API_KEY and other settings. Keys are still
// only read from the environment; this just fills it from the local .env when present.
if (fs.existsSync('.env')) {
  try {
    process.loadEnvFile('.env');
  } catch (error) {
    console.warn(`Could not read .env: ${error instanceof Error ? error.message : String(error)}`);
  }
}

/** A new `benign.log` wins over the two-day baseline once it exists. */
export const BENIGN_LOGS = ['data/real/benign.log', 'data/real/ubuntu_baseline_raw.log'];
export const MANIFEST = 'data/real/manifest.json';
export const REPORT = 'reports/benchmark_report';

export function firstExisting(files: readonly string[]): string | undefined {
  return files.find((f) => fs.existsSync(f));
}

export function readLog(file: string): ParsedLog & { sha256: string } {
  if (!fs.existsSync(file)) throw new Error(`Log not found: ${file}`);
  const text = fs.readFileSync(file, 'utf8');
  const parsed = parseAuditdLog(text);
  if (parsed.events.length === 0) {
    throw new Error(
      `${file} has no execve events. Export with "ausearch --raw"; the interpreted (-i) format is not supported.`
    );
  }
  return { ...parsed, sha256: logDigest(text) };
}

export function parseDetector(value: string | undefined): DetectorId {
  if (value === undefined) return DEFAULT_SCORING.detector;
  if (value === 'iforest' || value === 'eif') return value;
  throw new Error('--detector must be iforest or eif.');
}

export function parseOperatingPoint(value: string | undefined): OperatingPoint {
  if (value === undefined) return DEFAULT_SCORING.operating_point;
  if (OPERATING_POINTS.includes(value as OperatingPoint)) return value as OperatingPoint;
  throw new Error(`--op must be one of ${OPERATING_POINTS.join(', ')}.`);
}

export function readFlags<T extends NonNullable<ParseArgsConfig['options']>>(options: T) {
  return parseArgs({ options, strict: true }).values;
}

/** Runs a command and prints only the message on failure: these are user errors, not crashes. */
export async function main(name: string, run: () => Promise<void> | void): Promise<void> {
  try {
    await run();
  } catch (error) {
    console.error(`${name}: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}

export function percent(value: number | null | undefined, digits = 2): string {
  return value === null || value === undefined ? 'n/a' : `${(value * 100).toFixed(digits)}%`;
}
