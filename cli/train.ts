import fs from 'node:fs';
import path from 'node:path';
import { findEmbeddedLabels } from '../src/core/auditd';
import { BUNDLE_FILE, DETECTORS, saveBundle, trainBundle, VARIANTS } from '../src/core/bundle';
import { OPERATING_POINT_LABEL, OPERATING_POINTS } from '../src/core/types';
import { BENIGN_LOGS, firstExisting, main, percent, readFlags, readLog } from './common';

await main('cli:train', () => {
  const flags = readFlags({
    input: { type: 'string' },
    out: { type: 'string' },
  });
  const input = flags.input ?? firstExisting(BENIGN_LOGS);
  if (!input) throw new Error('No benign log found. Copy one to data/real/benign.log.');
  const out = flags.out ?? BUNDLE_FILE;
  const log = readLog(input);

  const leaks = findEmbeddedLabels(log.events);
  if (leaks.length > 0) {
    throw new Error(
      `${leaks.length} commands in ${input} look like attack-kit activity (first: "${leaks[0].command_line.slice(0, 80)}"). Training data must be benign only.`
    );
  }

  const started = performance.now();
  const bundle = trainBundle({
    events: log.events,
    sourceFile: path.basename(input),
    sourceSha256: log.sha256,
  });
  saveBundle(bundle, out);

  const { training } = bundle;
  console.log(`Trained ${VARIANTS.length} window variants in ${((performance.now() - started) / 1000).toFixed(1)}s`);
  console.log(`  provenance    ${bundle.provenance}`);
  console.log(`  source        ${input} (${log.stats.exec_events} execve events, ${log.stats.failed_execs} failed lookups ignored)`);
  console.log(`  fit           ${training.fit_events} events`);
  console.log(`  calibration   ${training.calibration_events} events (thresholds only)`);
  console.log(`  held out      ${training.benign_events - training.fit_events - training.calibration_events} events, not read, from ${training.holdout_starts_at}`);
  const primary = bundle.models.session_n3;
  for (const d of DETECTORS) {
    const row = OPERATING_POINTS.map((op) => {
      const t = primary.thresholds[d][op];
      return `${OPERATING_POINT_LABEL[op]}: ${t.threshold.toFixed(3)} (${percent(t.calibration_fpr)}${t.resolvable ? '' : ', too few events to measure'})`;
    });
    console.log(`  ${d.padEnd(8)}      ${row.join('  ')}`);
  }
  if (primary.constant_features.length > 0) {
    console.log(`  never varied  ${primary.constant_features.join(', ')} (iForest cannot split on these)`);
  }
  console.log(`  bundle        ${out} (${(fs.statSync(out).size / 1e6).toFixed(1)} MB)`);
  console.log(`  sha256        ${bundle.sha256}`);
});
