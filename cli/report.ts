import fs from 'node:fs';
import type { EvaluationReport } from '../src/eval/evaluate';
import { paddingPlacement, parseManifest } from '../src/eval/manifest';
import { renderReport } from '../src/eval/report';
import { main, MANIFEST, readFlags, REPORT } from './common';

/**
 * Rewrites the Markdown report from the saved JSON. Nothing is scored, triaged or sent to Gemini,
 * so a change to the report's wording keeps every figure, the LLM ones included, as evaluated.
 */
await main('cli:report', () => {
  const flags = readFlags({ manifest: { type: 'string', default: MANIFEST } });
  const file = `${REPORT}.json`;
  if (!fs.existsSync(file)) throw new Error(`No ${file}. Run cli:evaluate first.`);
  const report = JSON.parse(fs.readFileSync(file, 'utf8')) as EvaluationReport;

  // Reports written before padding_placement existed: read it from the step order in the labels.
  // It describes the capture and changes no figure.
  const saved: Partial<EvaluationReport['experiment1']> = report.experiment1;
  if (saved.padding_placement === undefined) {
    if (!fs.existsSync(flags.manifest)) {
      throw new Error(`${file} has no padding_placement and ${flags.manifest} is missing. Re-run cli:evaluate.`);
    }
    const placement = paddingPlacement(parseManifest(fs.readFileSync(flags.manifest, 'utf8')).scenarios);
    report.experiment1 = { ...report.experiment1, padding_placement: placement };
    fs.writeFileSync(file, `${JSON.stringify(report, null, 2)}\n`);
    console.log(`  added padding_placement (${placement}) to ${file}, read from ${flags.manifest}`);
  }

  fs.writeFileSync(`${REPORT}.md`, renderReport(report));
  console.log(`  rewrote ${REPORT}.md from ${file}; no scores or triage were recomputed`);
});
