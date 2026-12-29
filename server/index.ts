import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { createApp } from './app';

if (fs.existsSync('.env')) process.loadEnvFile('.env');

const root = process.cwd();
const host = process.env.HOST || '127.0.0.1';
const port = Number(process.env.PORT) || 3000;
const localUrl = `http://${host === '0.0.0.0' ? 'localhost' : host.includes(':') ? `[${host}]` : host}:${port}`;
const consoleUrl = (process.env.CONSOLE_URL?.trim() || localUrl).replace(/\/+$/, '');
const { app, live, close } = createApp({ root, consoleUrl });

if (process.argv.includes('--production')) {
  const dist = path.join(root, 'dist');
  app.use(express.static(dist));
  app.get('/{*path}', (_req, res) => res.sendFile(path.join(dist, 'index.html')));
} else {
  const { createServer } = await import('vite');
  const vite = await createServer({ server: { middlewareMode: true }, appType: 'spa' });
  app.use(vite.middlewares);
}

const server = app.listen(port, host, () => {
  console.log(`Console      ${localUrl}`);
  console.log(
    live
      ? `Live model   ${live.detector.name} (${live.detector.bundle.provenance}), sha256 ${live.detector.bundle.sha256.slice(0, 16)}`
      : 'Live model   none. Run npm run cli:train, then restart.'
  );
  if (!['127.0.0.1', 'localhost', '::1'].includes(host)) {
    console.log(
      `Network      reachable from other machines.${process.env.INGEST_TOKEN ? '' : ' Set INGEST_TOKEN to stop strangers posting events.'}`
    );
    if (!process.env.CONSOLE_URL) {
      console.log('Alert links  open only on this machine. Set CONSOLE_URL to the address others use.');
    }
  }
});

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    close();
    server.close();
    process.exit(0);
  });
}
