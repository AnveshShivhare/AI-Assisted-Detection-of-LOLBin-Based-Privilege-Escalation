import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { createApp } from '../server/app';
import { smallDetector } from './helpers';

// The services are systemd units, so these run where systemd and bash do.
const skip = process.platform === 'linux' && fs.existsSync('/bin/bash') ? false : 'needs Linux and bash';
const sensor = path.resolve('capture_kit/05_install_sensor.sh');
const detectorInstaller = path.resolve('deploy/install_detector_service.sh');
const wazuhInstaller = path.resolve('deploy/install_wazuh.sh');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'deploy-'));
const token = process.env.INGEST_TOKEN;
after(() => {
  if (token === undefined) delete process.env.INGEST_TOKEN;
  else process.env.INGEST_TOKEN = token;
  fs.rmSync(dir, { recursive: true, force: true });
});

/** Runs a script without blocking, so a server in this process can still answer it. */
function run(script: string, args: string[], env: Record<string, string> = {}) {
  return new Promise<{ status: number | null; output: string }>((resolve) => {
    const child = spawn('/bin/bash', [script, ...args], {
      env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: os.homedir(), ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let output = '';
    for (const stream of [child.stdout, child.stderr]) stream.on('data', (d) => (output += d));
    child.on('close', (status) => resolve({ status, output }));
  });
}

test('the sensor unit runs the shipper sandboxed and keeps the token out of the unit', { skip }, async () => {
  const { status, output } = await run(sensor, ['--print', 'http://192.168.122.1:3000']);
  assert.equal(status, 0, output);
  assert.match(output, /^EnvironmentFile=\/etc\/lotl-sensor\/sensor\.env$/m);
  assert.match(output, /^ExecStart=\/bin\/bash \/usr\/local\/lib\/lotl-sensor\/live_shipper\.sh \$\{LOTL_SERVER\}$/m);
  assert.match(output, /^Restart=always$/m);
  assert.match(output, /^ProtectSystem=strict$/m);
  assert.doesNotMatch(output, /INGEST_TOKEN/);

  const bad = await run(sensor, ['--print', 'ftp://192.168.122.1']);
  assert.equal(bad.status, 1);
  assert.match(bad.output, /Expected an address like/);
});

test('the sensor checks its token against the detector without sending a record', { skip, timeout: 20_000 }, async () => {
  process.env.INGEST_TOKEN = 'right-token';
  const { ingest, live, close } = createApp({ root: dir, dataDir: dir, detector: smallDetector() });
  const server = await new Promise<Server>((resolve) => {
    const s = ingest.listen(0, '127.0.0.1', () => resolve(s));
  });
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  try {
    const right = await run(sensor, ['--check', url], { INGEST_TOKEN: 'right-token' });
    assert.equal(right.status, 0, right.output);
    assert.match(right.output, /accepted the token/);

    const wrong = await run(sensor, ['--check', url], { INGEST_TOKEN: 'wrong-token' });
    assert.equal(wrong.status, 1);
    assert.match(wrong.output, /refused the token/);

    assert.equal(live!.stats().lines, 0, 'the check sends no audit record');
  } finally {
    close();
    server.close();
  }
  const away = await run(sensor, ['--check', url], { INGEST_TOKEN: 'right-token' });
  assert.equal(away.status, 1);
  assert.match(away.output, /No answer/);
});

test('the detector unit keeps the dashboard local and gives the bridge the ingest route', { skip }, async () => {
  const { status, output } = await run(detectorInstaller, ['--print'], { LOTL_ADDRESS: '192.168.122.1' });
  assert.equal(status, 0, output);
  assert.ok(output.includes(`WorkingDirectory=${path.resolve('.')}\n`), output);
  assert.match(output, /^Environment=HOST=127\.0\.0\.1$/m);
  assert.match(output, /^Environment=INGEST_HOST=192\.168\.122\.1$/m);
  assert.match(output, /^Environment=CONSOLE_URL=http:\/\/127\.0\.0\.1:3000$/m);
  assert.match(output, /^ExecStart=\/\S+ dist\/server\.mjs --production$/m);
  assert.doesNotMatch(output, /INGEST_TOKEN=|GEMINI/);

  for (const address of ['0.0.0.0', '127.0.0.1']) {
    const refused = await run(detectorInstaller, ['--print'], { LOTL_ADDRESS: address });
    assert.equal(refused.status, 1, address);
    assert.match(refused.output, /the VM reaches the host on/);
  }
});

test('Wazuh publishes only its dashboard, on 127.0.0.1, and reads the alerts read-only', { skip }, async () => {
  const { status, output } = await run(wazuhInstaller, ['--print']);
  assert.equal(status, 0, output);
  assert.deepEqual(output.match(/^PublishPort=.*$/gm), ['PublishPort=127.0.0.1:5601:5601']);
  assert.ok(
    output.includes(`Volume=${path.resolve('data/siem_alerts.json')}:/var/lotl/siem_alerts.json:ro,z\n`),
    'the manager mounts the detector alerts read-only'
  );
  assert.equal(output.match(/^Image=.*:4\.14\.12$/gm)?.length, 3, 'all three images are pinned to 4.14.12');
  // Passwords live in the env files and the indexer's user list, never in a unit.
  assert.doesNotMatch(output, /PASSWORD|SecretPassword|kibanaserver/);
  assert.equal(output.match(/^EnvironmentFile=/gm)?.length, 2);

  for (const [variable, value] of [
    ['LOTL_WAZUH_PORT', '443'],
    ['LOTL_WAZUH_HEAP', 'lots'],
  ]) {
    const refused = await run(wazuhInstaller, ['--print'], { [variable]: value });
    assert.equal(refused.status, 1, `${variable}=${value}`);
  }
});
