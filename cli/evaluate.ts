import fs from 'node:fs';
import path from 'node:path';
import { loadFrozenBundle } from '../src/lib/pipeline/bundle';
import {
  normalizeSyntheticEvents,
  parseAuditdLog,
} from '../src/lib/pipeline/telemetry';
import {
  renderBenchmarkMarkdown,
  runEvaluationSuite,
  type EvaluatedLabeledGroup,
} from '../src/lib/pipeline/evaluator';
import type {
  DataProvenance,
  EvaluationManifest,
  TelemetryEvent,
} from '../src/lib/pipeline/types';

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

function loadTelemetryFile(filePath: string, assumeBenign = false): TelemetryEvent[] {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Telemetry file not found: ${resolved}`);
  }
  const raw = fs.readFileSync(resolved, 'utf-8');
  if (resolved.endsWith('.log') || resolved.endsWith('.txt')) {
    return parseAuditdLog(raw, 'srv-linux-eval', assumeBenign);
  }
  const parsed = JSON.parse(raw);
  return normalizeSyntheticEvents(Array.isArray(parsed) ? parsed : [parsed]);
}

function filterByEpochWindow(
  events: TelemetryEvent[],
  startEpoch?: number,
  endEpoch?: number
): TelemetryEvent[] {
  if (startEpoch === undefined && endEpoch === undefined) return events;
  return events.filter((ev) => {
    const sec = Date.parse(ev.timestamp || '') / 1000;
    if (Number.isNaN(sec)) return true;
    if (startEpoch !== undefined && sec < startEpoch) return false;
    if (endEpoch !== undefined && sec > endEpoch) return false;
    return true;
  });
}

function buildSyntheticGroupsFromDataDir(): {
  benignTrain: TelemetryEvent[];
  benignHoldout: TelemetryEvent[];
  attackGroups: EvaluatedLabeledGroup[];
} {
  const allBenign = loadTelemetryFile('data/benign_telemetry.json', true).filter(
    (e) => (e.os_type || '').toLowerCase() === 'linux'
  );
  const splitIdx = Math.max(1, Math.floor(allBenign.length * 0.7));
  const benignTrain = allBenign.slice(0, splitIdx);
  const benignHoldout = allBenign.slice(splitIdx);

  const attackGroups: EvaluatedLabeledGroup[] = [];
  const tierFiles: Array<{ file: string; tier: 'tier1' | 'tier2' | 'tier3' }> = [
    { file: 'data/attack_tier1.json', tier: 'tier1' },
    { file: 'data/attack_tier2.json', tier: 'tier2' },
    { file: 'data/attack_tier3.json', tier: 'tier3' },
  ];

  for (const tf of tierFiles) {
    if (!fs.existsSync(path.resolve(tf.file))) continue;
    const events = loadTelemetryFile(tf.file, false).filter(
      (e) => (e.os_type || '').toLowerCase() === 'linux'
    );
    const byTech = new Map<string, TelemetryEvent[]>();
    for (const ev of events) {
      const key = `${ev.technique || 'Unknown'}||${ev.mitre_technique_id || 'None'}`;
      if (!byTech.has(key)) byTech.set(key, []);
      byTech.get(key)!.push(ev);
    }
    for (const [k, evs] of byTech.entries()) {
      const [technique, mitre_id] = k.split('||');
      attackGroups.push({
        events: evs,
        tier: tf.tier,
        technique,
        mitre_id,
        is_attack: true,
      });
    }
  }

  return { benignTrain, benignHoldout, attackGroups };
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const outDir = path.resolve(args['out-dir'] || 'evaluation/results');
  const threshold = Math.min(0.95, Math.max(0.05, Number(args.threshold ?? 0.5)));

  const hasManifest = Boolean(args.manifest);
  const defaultBundle = hasManifest
    ? 'models/real_auditd_bundle.json'
    : 'models/synthetic_reference_bundle.json';
  const bundlePath = path.resolve(args.bundle || defaultBundle);
  const { bundle, extractor, detector } = loadFrozenBundle(bundlePath);

  const provenance: DataProvenance =
    args.provenance?.toUpperCase() === 'REAL_AUDITD'
      ? 'REAL_AUDITD'
      : args.provenance?.toUpperCase() === 'SYNTHETIC'
        ? 'SYNTHETIC'
        : bundle.provenance;

  let benignTrain: TelemetryEvent[] = [];
  let benignHoldout: TelemetryEvent[] = [];
  let attackGroups: EvaluatedLabeledGroup[] = [];

  if (args.manifest) {
    const manifestPath = path.resolve(args.manifest);
    const manifestDir = path.dirname(manifestPath);
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf-8')) as EvaluationManifest;
    const baseDir = args['data-dir'] ? path.resolve(args['data-dir']) : manifestDir;

    const benignEntry = manifest.entries.find((e) => e.tier === 'benign');
    if (!benignEntry && !args.benign) {
      throw new Error('Manifest must contain a benign entry or pass --benign <path.log>.');
    }
    const benignPath = args.benign ? path.resolve(args.benign) : path.join(baseDir, benignEntry!.file);
    const allBenign = loadTelemetryFile(benignPath, true).filter(
      (e) => (e.os_type || '').toLowerCase() === 'linux'
    );
    const splitRatio = Math.min(0.95, Math.max(0.5, Number(args.split ?? 0.7)));
    const splitIdx = Math.max(1, Math.floor(allBenign.length * splitRatio));
    benignTrain = allBenign.slice(0, splitIdx);
    benignHoldout = allBenign.slice(splitIdx);

    for (const entry of manifest.entries) {
      if (entry.tier === 'benign') continue;
      const filePath = path.join(baseDir, entry.file);
      const rawEvents = loadTelemetryFile(filePath, false);
      const scoped = filterByEpochWindow(rawEvents, entry.start_epoch, entry.end_epoch);
      if (scoped.length === 0) continue;
      attackGroups.push({
        events: scoped,
        tier: entry.tier,
        technique: entry.technique,
        mitre_id: entry.mitre_id,
        is_attack: entry.is_attack,
        contains_isolated_probe: entry.contains_isolated_probe,
      });
    }
  } else {
    const syn = buildSyntheticGroupsFromDataDir();
    benignTrain = syn.benignTrain;
    benignHoldout = syn.benignHoldout;
    attackGroups = syn.attackGroups;
  }

  const report = runEvaluationSuite({
    bundle,
    bundleName: path.basename(bundlePath),
    extractor,
    detector,
    benignTrainEvents: benignTrain,
    benignHoldoutEvents: benignHoldout,
    attackGroups,
    threshold,
    provenance,
  });

  fs.mkdirSync(outDir, { recursive: true });
  const suffix = provenance === 'REAL_AUDITD' ? 'real' : 'synthetic';
  const jsonOut = path.join(outDir, `evaluation_summary_${suffix}.json`);
  const mdOut = path.join(outDir, `benchmark_report_${suffix}.md`);

  fs.writeFileSync(jsonOut, JSON.stringify(report, null, 2), 'utf-8');
  fs.writeFileSync(mdOut, renderBenchmarkMarkdown(report), 'utf-8');

  console.log(`=== AI-EDR Evaluation Complete (${provenance}) ===`);
  console.log(`Bundle:           ${report.bundle_name} (${report.bundle_sha256.slice(0, 16)}…)`);
  console.log(`Zero-Refit:       ${report.zero_refit_verified ? 'VERIFIED' : 'FAILED'}`);
  console.log(`Leakage Audit:    ${report.label_leakage_audit.passed ? 'PASSED' : 'FAILED'} (${report.label_leakage_audit.leaked_keys_detected} leaked keys)`);
  console.log(`Benign Holdout:   n=${report.heldout_benign_distribution.count}, median=${report.heldout_benign_distribution.median}, FPR@0.50=${report.heldout_benign_distribution.fpr_at_050}`);
  for (const row of report.experiment2_tiers) {
    console.log(
      `  ${row['Attack Evaluation Tier']}: P=${row.Precision} R=${row.Recall} F1=${row['F1-Score']} FPR=${row['Tier FPR']} (n=${row['Attack Events']})`
    );
  }
  console.log(`Saved JSON:       ${jsonOut}`);
  console.log(`Saved Markdown:   ${mdOut}`);
}

main();
