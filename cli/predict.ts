import fs from 'node:fs';
import path from 'node:path';
import { loadFrozenBundle } from '../src/lib/pipeline/bundle';
import {
  normalizeSyntheticEvents,
  parseAuditdLog,
  parseUploadedTelemetry,
} from '../src/lib/pipeline/telemetry';
import { explainAnomaly } from '../src/lib/pipeline/explainer';
import type { TelemetryEvent } from '../src/lib/pipeline/types';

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

function loadInputEvents(inputPath: string): TelemetryEvent[] {
  const resolved = path.resolve(inputPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Input telemetry file not found: ${resolved}`);
  }
  const raw = fs.readFileSync(resolved, 'utf-8');
  if (resolved.endsWith('.log') || resolved.endsWith('.txt')) {
    return parseAuditdLog(raw, 'srv-linux-unseen', false);
  }
  if (resolved.endsWith('.json')) {
    const parsed = JSON.parse(raw);
    return normalizeSyntheticEvents(Array.isArray(parsed) ? parsed : [parsed]);
  }
  return parseUploadedTelemetry(raw).events;
}

function stripLabels(events: TelemetryEvent[]): TelemetryEvent[] {
  return events.map((ev) => ({
    ...ev,
    label: 'unknown',
    tier: 0,
    technique: 'Unknown',
    mitre_technique_id: 'None',
  }));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const defaultBundle = fs.existsSync(path.resolve('models/real_auditd_bundle.json'))
    ? 'models/real_auditd_bundle.json'
    : 'models/synthetic_reference_bundle.json';

  const bundlePath = args.bundle || defaultBundle;
  const inputPath = args.input;
  if (!inputPath) {
    throw new Error(
      'Missing --input <path.log|json>. Example: npm run cli:predict -- --input data/real/tier1_gtfobins.log --explain'
    );
  }
  const threshold = Math.min(0.95, Math.max(0.05, Number(args.threshold ?? 0.5)));
  const shouldExplain = args.explain === 'true';
  const providerMode =
    args.provider === 'openai' || args.provider === 'groq' ? args.provider : 'offline';

  const { bundle, extractor, detector } = loadFrozenBundle(path.resolve(bundlePath));
  const initialExtFits = extractor.fitCallCount;
  const initialDetFits = detector.fitCallCount;

  const rawEvents = loadInputEvents(inputPath);
  const cleanEvents = stripLabels(rawEvents);

  if (cleanEvents.length === 0) {
    console.log('No correlated execution events parsed from input.');
    return;
  }

  const { X, metadataList } = extractor.transform(cleanEvents, 'window');
  const { scores } = detector.predictAnomaly(X);

  const zeroRefitVerified =
    extractor.fitCallCount === initialExtFits &&
    detector.fitCallCount === initialDetFits &&
    extractor.isFrozen &&
    detector.isFrozen;

  if (!zeroRefitVerified) {
    throw new Error('Zero-refit verification invariant violated during inference!');
  }

  const results = [];
  let flaggedCount = 0;

  for (let i = 0; i < cleanEvents.length; i++) {
    const score = scores[i] ?? 0;
    const flagged = score >= threshold;
    if (flagged) flaggedCount++;

    let explanation = undefined;
    if (flagged && shouldExplain) {
      const payload = detector.buildAnomalyPayload(X[i], metadataList[i], score);
      explanation = await explainAnomaly(payload, providerMode);
    }

    results.push({
      index: i,
      timestamp: cleanEvents[i].timestamp,
      process_name: cleanEvents[i].process_name,
      parent_process_name: cleanEvents[i].parent_process_name,
      command_line: cleanEvents[i].command_line,
      uid: cleanEvents[i].uid,
      euid: cleanEvents[i].euid,
      session_id: cleanEvents[i].session_id,
      anomaly_score: Number(score.toFixed(4)),
      flagged,
      top_deviations: detector.extractFeatureDeviations(X[i], 5),
      sliding_window_commands: metadataList[i]?.sliding_window_commands || [],
      ...(explanation ? { explanation } : {}),
    });
  }

  const outputObj = {
    bundle_name: path.basename(bundlePath),
    bundle_provenance: bundle.provenance,
    bundle_sha256: bundle.integrity_sha256,
    input_file: path.basename(inputPath),
    threshold,
    zero_refit_verified: zeroRefitVerified,
    total_events: results.length,
    flagged_count: flaggedCount,
    peak_score: results.length > 0 ? Math.max(...results.map((r) => r.anomaly_score)) : 0,
    events: results,
  };

  if (args.out) {
    const outResolved = path.resolve(args.out);
    fs.mkdirSync(path.dirname(outResolved), { recursive: true });
    fs.writeFileSync(outResolved, JSON.stringify(outputObj, null, 2), 'utf-8');
  }

  console.log('=== AI-EDR Frozen Zero-Refit Prediction Summary ===');
  console.log(`Bundle:           ${path.basename(bundlePath)} (${bundle.provenance})`);
  console.log(`SHA-256:          ${bundle.integrity_sha256.slice(0, 16)}…`);
  console.log(`Zero-Refit:       VERIFIED (fit calls: extractor=${extractor.fitCallCount}, detector=${detector.fitCallCount})`);
  console.log(`Input:            ${inputPath} (${results.length} events)`);
  console.log(`Threshold:        ${threshold.toFixed(2)}`);
  console.log(`Flagged:          ${flaggedCount} / ${results.length}`);
  console.log(`Peak Score:       ${outputObj.peak_score.toFixed(4)}`);

  const topFlagged = [...results]
    .filter((r) => r.flagged)
    .sort((a, b) => b.anomaly_score - a.anomaly_score)
    .slice(0, 8);

  if (topFlagged.length > 0) {
    console.log('\nTop Flagged Events:');
    for (const r of topFlagged) {
      const mitre = r.explanation ? ` [${r.explanation.mitre_id}] ${r.explanation.attributed_technique}` : '';
      console.log(
        `  #${String(r.index).padStart(3, '0')} | score=${r.anomaly_score.toFixed(4)} | ${r.process_name} | ${r.command_line.slice(0, 72)}${mitre}`
      );
    }
  }
  if (args.out) {
    console.log(`\nSaved JSON output to: ${path.resolve(args.out)}`);
  }
}

main().catch((err) => {
  console.error('[cli:predict] Error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
