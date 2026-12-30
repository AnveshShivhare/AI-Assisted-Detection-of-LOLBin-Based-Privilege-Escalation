import fs from 'node:fs';
import type { Server } from 'node:http';
import path from 'node:path';
import express, { type Express } from 'express';
import { createApp } from './app';

if (fs.existsSync('.env')) process.loadEnvFile('.env');

const root = process.cwd();
const host = process.env.HOST || '127.0.0.1';
const port = Number(process.env.PORT) || 3000;
const urlOf = (address: string) =>
  `http://${address === '0.0.0.0' ? 'localhost' : address.includes(':') ? `[${address}]` : address}:${port}`;
const localUrl = urlOf(host);
const consoleUrl = (process.env.CONSOLE_URL?.trim() || localUrl).replace(/\/+$/, '');
// A second address that serves sensors only: the dashboard stays where HOST puts it.
const ingestHost = process.env.INGEST_HOST?.trim() || '';
const sensors = Boolean(ingestHost) && ingestHost !== host && !['0.0.0.0', '::'].includes(host);
const { app, ingest, live, close } = createApp({
  root,
  consoleUrl,
  ...(sensors && { sensorsUrl: urlOf(ingestHost) }),
});

if (process.argv.includes('--production')) {
  const dist = path.join(root, 'dist');
  app.use(express.static(dist));
  app.get('/{*path}', (_req, res) => res.sendFile(path.join(dist, 'index.html')));
} else {
  const { createServer } = await import('vite');
  const vite = await createServer({ server: { middlewareMode: true }, appType: 'spa' });
  app.use(vite.middlewares);
}

function stop(message: string): never {
  console.error(message);
  close();
  process.exit(1);
}

/** Exits when the address cannot be used, so that a service manager starts it again. */
function listen(target: Express, address: string, ready: () => void): Server {
  return target.listen(port, address, (error) => {
    if (error) stop(`Cannot listen on ${address}:${port}: ${error.message}`);
    ready();
  });
}

if (sensors && !process.env.INGEST_TOKEN) {
  stop('INGEST_HOST needs INGEST_TOKEN, or anyone who can reach that address could post events.');
}

const servers = [
  listen(app, host, () => {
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
  }),
];

if (sensors) {
  servers.push(
    listen(ingest, ingestHost, () => console.log(`Sensors      ${urlOf(ingestHost)}/api/ingest/live, nothing else`))
  );
}

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    close();
    servers.forEach((server) => server.close());
    process.exit(0);
  });
}
