import fs from 'node:fs';
import path from 'node:path';
import {
  normalizeSyntheticEvents,
  parseAuditdLog,
  parseUploadedTelemetry,
} from '../src/lib/pipeline/telemetry';
import { saveFrozenBundle, trainAndFreezeBundle } from '../src/lib/pipeline/bundle';
import type { DataProvenance, TelemetryEvent } from '../src/lib/pipeline/types';

function parseArgs(argv: string[]): Record<string, string> {
  const args: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        args[key] = next;
        i++;
      } else {
        args[key] = 'true';
      }
    }
  }
  return args;
}

function loadBenignInput(inputPath: string, provenance: DataProvenance): TelemetryEvent[] {
  const resolved = path.resolve(inputPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Input file not found: ${resolved}`);
  }
  const raw = fs.readFileSync(resolved, 'utf-8');
  if (resolved.endsWith('.log') || resolved.endsWith('.txt')) {
    return parseAuditdLog(raw, 'srv-linux-baseline', true);
  }
  if (resolved.endsWith('.json')) {
    const parsed = JSON.parse(raw);
    const arr = Array.isArray(parsed) ? parsed : [parsed];
    const events = normalizeSyntheticEvents(arr);
    if (provenance === 'REAL_AUDITD') {
      return events.map((e) => ({ ...e, source_provenance: 'real_auditd (known-benign baseline)' }));
    }
    return events;
  }
  return parseUploadedTelemetry(raw).events;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const inputPath = args.input || 'data/benign_telemetry.json';
  const provenanceRaw = (args.provenance || (inputPath.endsWith('.log') ? 'REAL_AUDITD' : 'SYNTHETIC')).toUpperCase();
  const provenance: DataProvenance = provenanceRaw === 'REAL_AUDITD' ? 'REAL_AUDITD' : 'SYNTHETIC';
  const outPath =
    args.out ||
    (provenance === 'REAL_AUDITD'
      ? 'models/real_auditd_bundle.json'
      : 'models/synthetic_reference_bundle.json');
  const splitRatio = Math.min(0.95, Math.max(0.5, Number(args.split ?? 0.7)));
  const windowSize = Math.max(1, Math.min(10, parseInt(args.window || '3', 10) || 3));
  const nEstimators = Math.max(25, Math.min(500, parseInt(args.trees || '150', 10) || 150));
  const contamination = Math.min(0.2, Math.max(0.005, Number(args.contamination ?? 0.025)));
  const linuxOnly = args['linux-only'] === 'true' || provenance === 'REAL_AUDITD';

  const allEvents = loadBenignInput(inputPath, provenance);
  const filteredEvents = linuxOnly
    ? allEvents.filter((e) => (e.os_type || '').toLowerCase() === 'linux')
    : allEvents;

  if (filteredEvents.length < 10) {
    throw new Error(
      `Insufficient benign events (${filteredEvents.length}) in ${inputPath} to fit baseline.`
    );
  }

  // Chronological split (preserve temporal order for sliding windows)
  const splitIdx = Math.max(1, Math.floor(filteredEvents.length * splitRatio));
  const trainEvents = filteredEvents.slice(0, splitIdx);
  const holdoutEvents = filteredEvents.slice(splitIdx);

  const { bundle } = trainAndFreezeBundle(trainEvents, {
    provenance,
    trainingSource: path.basename(inputPath),
    windowSize,
    nEstimators,
    contamination,
    randomState: 42,
    holdoutCount: holdoutEvents.length,
    description:
      provenance === 'REAL_AUDITD'
        ? `Frozen Linux auditd benign baseline trained on ${trainEvents.length} events (split=${splitRatio}).`
        : `Legacy SYNTHETIC reference baseline trained on ${trainEvents.length} benign events (${linuxOnly ? 'linux-only' : 'mixed OS'}, split=${splitRatio}).`,
  });

  saveFrozenBundle(bundle, path.resolve(outPath));

  console.log('=== AI-EDR Batch Training Complete (Frozen Bundle Exported) ===');
  console.log(`Provenance:       ${bundle.provenance}`);
  console.log(`Source file:      ${inputPath}`);
  console.log(`OS scope:         ${bundle.os_scope}`);
  console.log(`Train / Holdout:  ${trainEvents.length} / ${holdoutEvents.length} (split ${splitRatio})`);
  console.log(`Window / Trees:   N=${windowSize} / ${nEstimators} trees`);
  console.log(`Features:         ${bundle.extractor_state.featureNames.length} (${bundle.extractor_state.nlpMethod})`);
  console.log(`Train Dist:       median=${bundle.benign_train_distribution.median}, p95=${bundle.benign_train_distribution.p95}, p99=${bundle.benign_train_distribution.p99}, FPR@0.50=${bundle.benign_train_distribution.fpr_at_050}`);
  console.log(`Bundle path:      ${path.resolve(outPath)}`);
  console.log(`SHA-256 digest:   ${bundle.integrity_sha256}`);
}

main();
