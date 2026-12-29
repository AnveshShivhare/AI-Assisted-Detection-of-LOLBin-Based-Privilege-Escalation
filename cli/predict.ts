import fs from 'node:fs';
import path from 'node:path';
import { BUNDLE_FILE, FrozenDetector } from '../src/core/bundle';
import { OPERATING_POINT_LABEL } from '../src/core/types';
import { createAlert } from '../src/siem/alert';
import { isLlmConfigured } from '../src/triage';
import { main, parseDetector, parseOperatingPoint, readFlags, readLog } from './common';

await main('cli:predict', async () => {
  const flags = readFlags({
    input: { type: 'string' },
    bundle: { type: 'string' },
    detector: { type: 'string' },
    op: { type: 'string' },
    triage: { type: 'string' },
    out: { type: 'string' },
  });
  if (!flags.input) throw new Error('Pass --input <file.log>.');
  const detectorId = parseDetector(flags.detector);
  const operatingPoint = parseOperatingPoint(flags.op);
  const triageMode = flags.triage === 'llm' ? 'llm' : 'offline';
  if (triageMode === 'llm' && !isLlmConfigured()) {
    console.warn('GEMINI_API_KEY is not set; every alert will use the offline rules.');
  }

  const detector = FrozenDetector.load(flags.bundle ?? BUNDLE_FILE);
  const { events } = readLog(flags.input);
  const { threshold } = detector.model().thresholds[detectorId][operatingPoint];
  const score = detector.scorer();

  const outDir = flags.out ?? path.join('reports', 'predictions', path.basename(flags.input, '.log'));
  fs.mkdirSync(outDir, { recursive: true });
  const scoresFile = path.join(outDir, 'scores.ndjson');
  const alertsFile = path.join(outDir, 'siem_alerts.ndjson');
  const scoreLines: string[] = [];
  const alerts = [];
  for (const event of events) {
    const scored = score(event);
    const flagged = scored.scores[detectorId] >= threshold;
    const alert = flagged
      ? await createAlert(detector, scored, { detectorId, operatingPoint, triageMode })
      : null;
    if (alert) alerts.push(alert);
    scoreLines.push(
      JSON.stringify({
        event_id: event.event_id,
        timestamp: event.timestamp,
        provenance: event.source_provenance,
        session_id: event.session_id,
        pid: event.pid,
        uid: event.uid,
        euid: event.euid,
        parent_binary: event.parent_binary,
        binary: event.binary,
        command_line: event.command_line,
        score_iforest: Number(scored.scores.iforest.toFixed(4)),
        score_eif: Number(scored.scores.eif.toFixed(4)),
        flagged,
        verdict: alert?.triage.verdict ?? null,
        mitre_id: alert?.triage.mitre_id ?? null,
      })
    );
  }
  detector.verifyIntegrity();
  fs.writeFileSync(scoresFile, `${scoreLines.join('\n')}\n`);
  fs.writeFileSync(alertsFile, alerts.map((a) => `${JSON.stringify(a)}\n`).join(''));

  console.log(`${flags.input}: ${alerts.length} of ${events.length} events flagged`);
  console.log(`  bundle     ${detector.name} (${detector.bundle.provenance}), sha256 ${detector.bundle.sha256.slice(0, 16)} verified before and after scoring`);
  console.log(`  threshold  ${detectorId} ${threshold.toFixed(3)} (${OPERATING_POINT_LABEL[operatingPoint]})`);
  for (const a of [...alerts].sort((x, y) => y.detection.anomaly_score - x.detection.anomaly_score).slice(0, 10)) {
    console.log(`  ${a.detection.anomaly_score.toFixed(3)}  ${a.triage.verdict.padEnd(13)} ${a.triage.mitre_id.padEnd(9)} ${a.event.command_line.slice(0, 90)}`);
  }
  console.log(`  wrote      ${scoresFile}`);
  console.log(`             ${alertsFile}`);
});
