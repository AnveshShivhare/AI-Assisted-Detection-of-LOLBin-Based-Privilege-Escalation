import fs from 'node:fs';
import path from 'node:path';
import { BUNDLE_FILE, FrozenDetector } from '../src/core/bundle';
import { runEvaluation } from '../src/eval/evaluate';
import { parseManifest } from '../src/eval/manifest';
import { renderReport } from '../src/eval/report';
import { BENIGN_LOGS, main, MANIFEST, percent, readFlags, readLog, REPORT } from './common';

await main('cli:evaluate', async () => {
  const flags = readFlags({
    bundle: { type: 'string' },
    benign: { type: 'string' },
    attacks: { type: 'string' },
    manifest: { type: 'string', default: MANIFEST },
    llm: { type: 'boolean', default: false },
    'llm-max': { type: 'string', default: '40' },
  });
  const detector = FrozenDetector.load(flags.bundle ?? BUNDLE_FILE);

  const { source_file, source_sha256 } = detector.bundle.training;
  const benignFile =
    flags.benign ?? BENIGN_LOGS.find((f) => path.basename(f) === source_file && fs.existsSync(f));
  if (!benignFile) throw new Error(`Cannot find ${source_file}, the log this bundle was trained on.`);
  const benign = readLog(benignFile);
  if (benign.sha256 !== source_sha256) {
    throw new Error(
      `${benignFile} is not the log this bundle was trained on, so the hold-out could contain training events. Re-run cli:train.`
    );
  }

  const manifestFile = flags.manifest;
  if (!fs.existsSync(manifestFile)) {
    throw new Error(`No labels at ${manifestFile}. Add an attack log and its manifest first (see README.md).`);
  }
  // Only the location of the labels is known here. Their contents are read inside runEvaluation,
  // after predictions are sealed. The attack log sits beside its manifest.
  const attacks = readLog(flags.attacks ?? path.join(path.dirname(manifestFile), 'attacks.log'));

  const report = await runEvaluation({
    detector,
    benign: benign.events,
    attacks: attacks.events,
    openManifest: () => parseManifest(fs.readFileSync(manifestFile, 'utf8')),
    llm: flags.llm ? { maxCalls: Number(flags['llm-max']) } : undefined,
  });

  fs.mkdirSync(path.dirname(REPORT), { recursive: true });
  fs.writeFileSync(`${REPORT}.json`, `${JSON.stringify(report, null, 2)}\n`);
  fs.writeFileSync(`${REPORT}.md`, renderReport(report));

  console.log(`${report.stage}: ${report.data.scenarios} scenarios, ${report.data.holdout_events} held-out benign events`);
  for (const p of report.experiment2.operating_points) {
    console.log(`  ${p.detector.padEnd(8)} ${p.label.padEnd(13)} hold-out FPR ${percent(p.holdout_fpr.rate).padStart(7)}  scenarios caught ${p.scenario_tpr.hits}/${p.scenario_tpr.total}  events ${p.event_tpr.hits}/${p.event_tpr.total}`);
  }
  for (const e of report.experiment4.engines) {
    console.log(`  ${e.engine}: ${e.status === 'evaluated' ? `${e.answered} answers, faithful ${percent(e.faithful.rate, 0)}, median ${e.median_latency_ms} ms` : `not evaluated (${e.reason})`}`);
  }
  console.log(report.submission_ready ? '  Ready to cite.' : '  Not ready to cite:');
  for (const blocker of report.blockers) console.log(`    - ${blocker}`);
  console.log(`  wrote ${REPORT}.json and ${REPORT}.md`);
});
