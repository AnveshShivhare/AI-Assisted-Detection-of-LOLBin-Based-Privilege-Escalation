import fs from 'node:fs';
import { replayLog } from '../src/siem/replay';
import type { IngestResult } from '../src/siem/pipeline';
import { PROVENANCE } from '../src/core/types';
import { main, readFlags } from './common';

await main('cli:replay', async () => {
  const flags = readFlags({
    input: { type: 'string' },
    url: { type: 'string', default: 'http://127.0.0.1:3000' },
    speed: { type: 'string', default: '1' },
    host: { type: 'string', default: 'replay-host' },
  });
  const { input } = flags;
  if (!input) throw new Error('Pass --input <file.log>.');
  if (!fs.existsSync(input)) throw new Error(`Log not found: ${input}`);
  const speed = Number(flags.speed);
  if (!(speed > 0)) throw new Error('--speed must be a positive number.');

  const target = new URL('/api/ingest/live', flags.url);
  target.searchParams.set('host', flags.host);
  target.searchParams.set('provenance', PROVENANCE);
  const headers: Record<string, string> = { 'Content-Type': 'text/plain' };
  if (process.env.INGEST_TOKEN) headers.Authorization = `Bearer ${process.env.INGEST_TOKEN}`;

  let alerts = 0;
  const sent = await replayLog(
    fs.readFileSync(input, 'utf8'),
    async (body) => {
      const response = await fetch(target, { method: 'POST', headers, body }).catch(() => {
        throw new Error(`No server at ${flags.url}. Start it with npm run dev.`);
      });
      if (!response.ok) throw new Error(`Server replied ${response.status}: ${await response.text()}`);
      const result = (await response.json()) as IngestResult;
      for (const a of result.alerts) {
        alerts++;
        console.log(`  ${a.detection.anomaly_score.toFixed(3)}  ${a.triage.verdict.padEnd(13)} ${a.triage.mitre_id.padEnd(9)} ${a.event.command_line.slice(0, 90)}`);
      }
    },
    { speed }
  );
  console.log(`Replayed ${sent} lines from ${input} at ${speed}x: ${alerts} alerts`);
});
