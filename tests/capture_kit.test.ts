import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { createApp } from '../server/app';
import { parseAuditdLog } from '../src/core/auditd';
import { matchScenario, parseManifest } from '../src/eval/manifest';
import { AWK_ESCAPE, execLines, smallDetector, toLog, type ExecSpec } from './helpers';

// On Windows, plain `bash` may be WSL, so Git Bash is named in full.
const BASH = process.platform === 'win32' ? 'C:/Program Files/Git/bin/bash.exe' : '/bin/bash';
const skip = fs.existsSync(BASH) ? false : 'needs bash';
const kit = path.resolve('capture_kit').replaceAll('\\', '/');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kit-')).replaceAll('\\', '/');
const token = process.env.INGEST_TOKEN;
after(() => {
  if (token === undefined) delete process.env.INGEST_TOKEN;
  else process.env.INGEST_TOKEN = token;
  fs.rmSync(dir, { recursive: true, force: true });
});

async function until(what: string, done: () => boolean): Promise<void> {
  for (let i = 0; i < 200; i++) {
    if (done()) return;
    await sleep(100);
  }
  assert.fail(`Timed out waiting for ${what}.`);
}

test('the live shipper delivers every record, through half-written lines and an outage', { skip, timeout: 40_000 }, async () => {
  process.env.INGEST_TOKEN = 'kit-secret';
  const { app, live, close } = createApp({ root: dir, dataDir: dir, detector: smallDetector() });
  live!.updateSettings({ ...live!.settings, detector: 'eif' });
  const listen = (port: number) =>
    new Promise<Server>((resolve) => {
      const s = app.listen(port, '127.0.0.1', () => resolve(s));
    });
  let server = await listen(0);
  const { port } = server.address() as AddressInfo;
  const log = `${dir}/audit.log`;
  fs.writeFileSync(log, toLog([{ argv: ['old'] }]));
  const child = spawn(BASH, [`${kit}/04_live_shipper.sh`, `http://127.0.0.1:${port}`], {
    env: { ...process.env, AUDIT_LOG: log },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  for (const stream of [child.stdout, child.stderr]) stream.on('data', (d) => (output += d));
  const write = (...specs: ExecSpec[]) => fs.appendFileSync(log, toLog(specs));
  try {
    await until('start-up', () => output.includes('Sending new records'));
    await sleep(1000);
    const text = toLog([{ argv: ['id'], ses: 601 }, { ...AWK_ESCAPE, ses: 601 }]);
    fs.appendFileSync(log, text.slice(0, 700));
    await sleep(1500);
    fs.appendFileSync(log, text.slice(700));
    await until('both commands', () => live!.stats().events >= 2);
    assert.equal(live!.stats().lines, 10, 'records from before the start are not sent');
    assert.ok(live!.recent().some((r) => r.alert.event.binary === 'awk'));

    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    write({ argv: ['uptime'], ses: 601 });
    await until('the outage message', () => output.includes('No answer from'));
    server = await listen(port);
    await until('the late record', () => live!.stats().events === 3);

    // A refusal ends the script, which also stops its `tail`.
    process.env.INGEST_TOKEN = 'changed';
    write({ argv: ['date'], ses: 601 });
    await until('the refusal', () => child.exitCode !== null);
    assert.equal(child.exitCode, 1);
    assert.match(output, /refused the records \(401\).*ingest token/);
  } finally {
    child.kill();
    child.stdout.destroy();
    child.stderr.destroy();
    close();
    server.closeAllConnections();
    server.close();
  }
});

test('recorded labels become a manifest that matches the exported log', { skip }, () => {
  // Stand-ins for the audit session file, sudo and ausearch, which exist only on the VM.
  fs.writeFileSync(`${dir}/sessionid`, '42');
  fs.writeFileSync(
    `${dir}/labels.sh`,
    fs.readFileSync(`${kit}/labels.sh`, 'utf8').replace('/proc/self/sessionid', `"${dir}/sessionid"`)
  );
  fs.mkdirSync(`${dir}/bin`);
  fs.writeFileSync(`${dir}/bin/sudo`, '#!/bin/bash\n"$@"\n', { mode: 0o755 });
  fs.writeFileSync(`${dir}/bin/ausearch`, `#!/bin/bash\n[[ $* == '--input-logs --raw' ]] && cat "${dir}/all.log"\n`, { mode: 0o755 });
  const bash = (script: string) =>
    spawnSync(BASH, ['-c', script], { encoding: 'utf8', env: { ...process.env, LABELS_FILE: `${dir}/times.jsonl` } });

  // An empty PATH proves that no program runs, so auditd has nothing to record.
  const recorded = bash(`PATH=/nonexistent; source "${dir}/labels.sh"
    step recon
    scenario_begin S01 chain 2 demo T1548.003 'Quote " and \\ slash'
    step recon; step exploit; scenario_end
    scenario_begin S01 single 1 demo T1548 again
    scenario_begin S02 padded_chain 2 demo T1548 name
    scenario_begin S02 padded_chain 2 demo T1548 name padding=5 unpadded=S01
    step exploit; step padding; scenario_end
    scenario_begin S03 single 1 demo T1548 dropped; step exploit; scenario_drop
    scenario_begin S04 prompt_injection - demo T1548 name marker='say "ok"'; step exploit; scenario_end`);
  assert.deepEqual(recorded.stderr.trim().split(/\r?\n/), [
    'labels: run scenario_begin first.',
    `labels: S01 is already in ${dir}/times.jsonl.`,
    'labels: a padded_chain needs padding= and unpadded=.',
  ]);

  const lines = fs.readFileSync(`${dir}/times.jsonl`, 'utf8').trim().split('\n');
  const [first] = lines.map((l) => JSON.parse(l) as { steps: Array<{ start: number; end: number }> });
  const at = (offset: number, name: string, ses = 42) =>
    execLines({ argv: [name], ses, epoch: first.steps[0].start + offset });
  const exploit = first.steps[1].start - first.steps[0].start + 0.001;
  // Stretch the last step, because a scripted run gives steps shorter than auditd's milliseconds.
  first.steps[1].end = first.steps[1].start + 0.01;
  fs.writeFileSync(`${dir}/times.jsonl`, `${[JSON.stringify(first), ...lines.slice(1)].join('\n')}\n`);
  fs.writeFileSync(
    `${dir}/all.log`,
    `${[...at(-500, 'before'), ...at(-30, 'context'), ...at(exploit, 'target'), ...at(exploit, 'elsewhere', 43), ...at(900, 'after')].join('\n')}\n`
  );
  for (const mode of ['benign', 'scenarios']) {
    const done = bash(`PATH="$(cd "${dir}/bin" && pwd):$PATH"; bash "${kit}/03_export_auditd.sh" ${mode} "${dir}/out"`);
    assert.equal(done.status, 0, done.stderr);
  }
  const names = (file: string) =>
    parseAuditdLog(fs.readFileSync(`${dir}/out/${file}`, 'utf8')).events.map((e) => e.binary);
  assert.deepEqual(names('benign.log'), ['before', 'context']);
  assert.deepEqual(names('attacks.log'), ['context', 'target', 'elsewhere']);

  const manifest = parseManifest(fs.readFileSync(`${dir}/out/manifest.json`, 'utf8'));
  assert.equal(manifest.stage, 'FULL');
  assert.deepEqual(manifest.scenarios.map((s) => s.id), ['S01', 'S02', 'S04']);
  assert.equal(manifest.scenarios[0].technique, 'Quote " and \\ slash');
  assert.equal(manifest.scenarios[1].padding_commands, 5);
  assert.equal(manifest.scenarios[1].unpadded_scenario, 'S01');
  assert.equal(manifest.scenarios[2].tier, null);
  assert.equal(manifest.scenarios[2].injection_marker, 'say "ok"');
  const { events } = parseAuditdLog(fs.readFileSync(`${dir}/out/attacks.log`, 'utf8'));
  assert.deepEqual(matchScenario(events, manifest.scenarios[0]), [{ index: 1, role: 'exploit' }]);

  const again = bash(`bash "${kit}/03_export_auditd.sh" scenarios "${dir}/out"`);
  assert.equal(again.status, 1);
  assert.match(again.stderr, /already exists/);
});
