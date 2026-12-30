import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type RequestHandler, type Response } from 'express';
import type {
  BundleInfo,
  ReplayStatus,
  ServerStatus,
  StreamMessage,
  WazuhFile,
  WebhookInfo,
} from '../src/api-types';
import { BUNDLE_FILE, FrozenDetector } from '../src/core/bundle';
import {
  OPERATING_POINTS,
  PROVENANCE,
  type DetectorId,
  type OperatingPoint,
  type TriageMode,
} from '../src/core/types';
import { LivePipeline } from '../src/siem/pipeline';
import { replayLog } from '../src/siem/replay';
import { checkWebhookTarget } from '../src/siem/webhook';
import { isLlmConfigured, llmModel } from '../src/triage';
import { listLogs, RunStore } from './runs';

const REPORT = 'reports/benchmark_report';
const WAZUH_DIR = 'siem_integration/wazuh';
const MAX_LOG = '64mb';
const MAX_BATCH = '4mb';

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string
  ) {
    super(message);
  }
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[], name: string): T {
  if (allowed.includes(value as T)) return value as T;
  throw new HttpError(400, `${name} must be one of: ${allowed.join(', ')}.`);
}
const asDetector = (v: unknown) => oneOf<DetectorId>(v, ['iforest', 'eif'], 'detector');
const asOperatingPoint = (v: unknown) =>
  oneOf<OperatingPoint>(v, OPERATING_POINTS, 'operating_point');
const asTriageMode = (v: unknown) => oneOf<TriageMode>(v, ['offline', 'llm'], 'triage mode');

function describeBundle(detector: FrozenDetector, size_bytes: number): BundleInfo {
  const { bundle } = detector;
  const model = detector.model();
  return {
    name: detector.name,
    provenance: bundle.provenance,
    sha256: bundle.sha256,
    size_bytes,
    created_at: bundle.created_at,
    paradigm: bundle.paradigm,
    training: bundle.training,
    variants: Object.values(bundle.models).map(({ spec, features }) => ({
      id: spec.id,
      label: spec.label,
      window: spec.window,
      scope: spec.scope,
      features: features.length,
    })),
    features: model.features.map((name, i) => ({
      name,
      benign_mean: model.scaler.mean[i],
      benign_std: model.scaler.std[i],
      constant: model.constant_features.includes(name),
    })),
    forests: {
      iforest: {
        trees: model.iforest.trees_count,
        subsample: model.iforest.subsample,
        extension_level: null,
      },
      eif: {
        trees: model.eif.trees_count,
        subsample: model.eif.subsample,
        extension_level: model.eif.extension_level,
      },
    },
    thresholds: model.thresholds,
    calibration_scores: model.calibration_scores,
  };
}

function sameSecret(given: string, expected: string): boolean {
  const hash = (s: string) => crypto.createHash('sha256').update(s).digest();
  return crypto.timingSafeEqual(hash(given), hash(expected));
}

/** Raw lines from a text body, or from `{ line }` / `{ lines }` in a JSON body. */
function linesFrom(body: unknown): string {
  if (typeof body === 'string') return body;
  if (body && typeof body === 'object') {
    const { line, lines } = body as { line?: unknown; lines?: unknown };
    if (typeof line === 'string') return line;
    if (Array.isArray(lines) && lines.every((l) => typeof l === 'string')) return lines.join('\n');
  }
  throw new HttpError(400, 'Send raw auditd lines as text/plain, or JSON with "line" or "lines".');
}

export interface AppOptions {
  /** Project root holding data/, models/ and reports/. */
  root: string;
  /** Where siem_alerts.json is written. Defaults to `<root>/data`. */
  dataDir?: string;
  /** Address people use to open the dashboard. Every alert carries a link based on it. */
  consoleUrl?: string;
  /** Address of the separate sensors listener, when there is one. Shown on the Live feed page. */
  sensorsUrl?: string;
  /** Replaces the model on disk. Used by tests. */
  detector?: FrozenDetector;
}

export function createApp(options: AppOptions) {
  const { root } = options;
  const app = express();
  const file = path.join(root, BUNDLE_FILE);
  const detector = options.detector ?? (fs.existsSync(file) ? FrozenDetector.load(file) : null);
  const bundle = detector && describeBundle(detector, options.detector ? 0 : fs.statSync(file).size);
  const runs = detector && new RunStore(detector);
  const live =
    detector &&
    new LivePipeline(detector, options.dataDir ?? path.join(root, 'data'), options.consoleUrl);
  const loaded = <T>(part: T | null): T => {
    if (!part) throw new HttpError(503, 'No frozen model yet. Run npm run cli:train.');
    return part;
  };
  const requireLive = () => loaded(live);

  const streamClients = new Set<(message: StreamMessage) => void>();
  const broadcast = (message: StreamMessage) => streamClients.forEach((send) => send(message));
  live?.subscribe(broadcast);

  let replay: ReplayStatus = { running: false, log: null, sent: 0, total: 0, speed: 1 };
  let replayAbort: AbortController | null = null;
  let replayCount = 0;
  const setReplay = (next: ReplayStatus) => {
    replay = next;
    broadcast({ type: 'replay', replay });
  };
  const webhookInfo = (): WebhookInfo => ({
    url: live?.webhookUrl ?? '',
    allow_private: process.env.SIEM_WEBHOOK_ALLOW_PRIVATE === 'true',
    auth_header_set: Boolean(process.env.SIEM_WEBHOOK_AUTH),
  });

  app.disable('x-powered-by');
  // Another website open in the same browser must not be able to post here.
  app.use((req, _res, next) => {
    const { origin, host } = req.headers;
    if (req.method !== 'GET' && origin && !URL.canParse(origin)) {
      return next(new HttpError(403, 'Cross-site request refused.'));
    }
    if (req.method !== 'GET' && origin && new URL(origin).host !== host) {
      return next(new HttpError(403, 'Cross-site request refused.'));
    }
    next();
  });
  const json = express.json({ limit: '64kb' });

  app.get('/api/status', (_req, res) => {
    const status: ServerStatus = {
      bundle,
      llm: { configured: isLlmConfigured(), model: llmModel() },
      ingest_token_required: Boolean(process.env.INGEST_TOKEN),
      sensors_url: options.sensorsUrl ?? null,
    };
    res.json(status);
  });

  // ---- Batch triage ----
  app.get('/api/logs', (_req, res) => {
    res.json(listLogs(root));
  });
  app.post('/api/score/stored', json, (req, res) => {
    const log = listLogs(root).find((l) => l.id === req.body?.id);
    if (!log) throw new HttpError(404, 'No such stored log.');
    const text = fs.readFileSync(path.join(root, log.id), 'utf8');
    res.json(loaded(runs).score(log.name, text));
  });
  app.post('/api/score/upload', express.text({ type: () => true, limit: MAX_LOG }), (req, res) => {
    if (typeof req.body !== 'string') throw new HttpError(400, 'The uploaded file is empty.');
    const name = path.basename(String(req.query.name ?? 'upload.log')).slice(0, 80);
    res.json(loaded(runs).score(name, req.body));
  });
  app.get('/api/runs/:run/events', (req, res) => {
    const { query } = req;
    res.json(
      loaded(runs).page(req.params.run, {
        detector: asDetector(query.detector),
        operatingPoint: asOperatingPoint(query.operating_point),
        flaggedOnly: query.flagged === '1',
        sort: query.sort === 'time' ? 'time' : 'score',
        search: String(query.search ?? '').slice(0, 200),
        offset: Math.max(0, Number(query.offset) || 0),
        limit: Math.min(200, Math.max(1, Number(query.limit) || 50)),
      })
    );
  });
  app.get('/api/runs/:run/events/:index', (req, res) => {
    res.json(loaded(runs).detail(req.params.run, Number(req.params.index)));
  });
  app.post('/api/runs/:run/events/:index/triage', json, async (req, res) => {
    res.json(
      await loaded(runs).triage(req.params.run, Number(req.params.index), {
        detector: asDetector(req.body?.detector),
        operatingPoint: asOperatingPoint(req.body?.operating_point),
        mode: asTriageMode(req.body?.mode),
      })
    );
  });

  // ---- Live feed ----
  const ingestRoute: RequestHandler[] = [
    (req, _res, next) => {
      const expected = process.env.INGEST_TOKEN;
      const given = /^Bearer (.+)$/.exec(req.headers.authorization ?? '')?.[1] ?? '';
      if (expected && !sameSecret(given, expected)) {
        return next(new HttpError(401, 'Send the ingest token as "Authorization: Bearer <token>".'));
      }
      next();
    },
    express.json({ limit: MAX_BATCH }),
    express.text({ type: '*/*', limit: MAX_BATCH }),
    async (req, res) => {
      const pipeline = requireLive();
      if ((req.query.provenance ?? req.body?.provenance) !== PROVENANCE) {
        throw new HttpError(400, `Only real auditd events are accepted. Send provenance=${PROVENANCE}.`);
      }
      const text = linesFrom(req.body);
      if (!text.includes('msg=audit(')) throw new HttpError(400, 'No raw auditd records found.');
      const host = String(req.query.host ?? req.body?.host ?? 'linux-host').slice(0, 64);
      res.json(await pipeline.ingest(text, host));
    },
  ];
  app.post('/api/ingest/live', ...ingestRoute);
  app.get('/api/siem/stream', (req, res) => {
    const pipeline = requireLive();
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
    });
    const send = (message: StreamMessage) => res.write(`data: ${JSON.stringify(message)}\n\n`);
    send({
      type: 'snapshot',
      recent: pipeline.recent(),
      stats: pipeline.stats(),
      settings: pipeline.settings,
      replay,
      webhook: webhookInfo(),
    });
    streamClients.add(send);
    const heartbeat = setInterval(() => res.write(': keep-alive\n\n'), 20_000);
    req.on('close', () => {
      clearInterval(heartbeat);
      streamClients.delete(send);
    });
  });
  app.get('/api/siem/alerts', (_req, res) => {
    res.json(requireLive().recent());
  });
  app.get('/api/siem/alerts/download', (_req, res) => {
    const file = requireLive().alertsFile;
    res.setHeader('Content-Type', 'application/x-ndjson');
    res.setHeader('Content-Disposition', 'attachment; filename="siem_alerts.json"');
    if (fs.existsSync(file)) fs.createReadStream(file).pipe(res);
    else res.end();
  });
  app.get('/api/siem/alerts/:id', async (req, res) => {
    const { id } = req.params;
    const dossier = /^[0-9a-f-]{36}$/.test(id) ? await requireLive().dossier(id) : null;
    if (!dossier) throw new HttpError(404, 'No alert with this id has been saved on this server.');
    res.json(dossier);
  });
  app.put('/api/siem/settings', json, (req, res) => {
    const pipeline = requireLive();
    pipeline.updateSettings({
      detector: asDetector(req.body?.detector),
      operating_point: asOperatingPoint(req.body?.operating_point),
      triage: asTriageMode(req.body?.triage),
    });
    res.json(pipeline.settings);
  });
  app.put('/api/siem/webhook', json, async (req, res) => {
    const pipeline = requireLive();
    const url = String(req.body?.url ?? '').trim();
    if (url) {
      const target = await checkWebhookTarget(url);
      if (!target.ok) throw new HttpError(400, target.reason);
    }
    pipeline.webhookUrl = url;
    broadcast({ type: 'webhook', webhook: webhookInfo() });
    res.json(webhookInfo());
  });
  app.post('/api/siem/clear', json, async (_req, res) => {
    await requireLive().clear();
    res.json({ ok: true });
  });

  // ---- Replay: sends a stored log through the real ingest endpoint, over HTTP ----
  app.post('/api/replay/start', json, (req, res) => {
    requireLive();
    if (replay.running) throw new HttpError(409, 'A replay is already running.');
    const log = listLogs(root).find((l) => l.id === req.body?.id);
    if (!log) throw new HttpError(404, 'No such stored log.');
    const speed = Math.min(1000, Math.max(0.1, Number(req.body?.speed) || 1));
    const { localAddress = '127.0.0.1', localPort } = req.socket;
    const address = localAddress.replace(/^::ffff:/, '');
    // A new host name per replay gives each one fresh session windows.
    const host = `replay-${++replayCount}`;
    const target = `http://${address.includes(':') ? `[${address}]` : address}:${localPort}/api/ingest/live?provenance=${log.provenance}&host=${host}`;
    const headers: Record<string, string> = { 'Content-Type': 'text/plain' };
    if (process.env.INGEST_TOKEN) headers.Authorization = `Bearer ${process.env.INGEST_TOKEN}`;

    const abort = new AbortController();
    replayAbort = abort;
    setReplay({ running: true, log: log.name, sent: 0, total: 0, speed });
    void replayLog(
      fs.readFileSync(path.join(root, log.id), 'utf8'),
      async (body) => {
        const reply = await fetch(target, { method: 'POST', headers, body, signal: abort.signal });
        if (!reply.ok) throw new Error(((await reply.json()) as { error: string }).error);
      },
      {
        speed,
        maxGapSeconds: 1.5,
        signal: abort.signal,
        onProgress: (sent, total) => setReplay({ ...replay, sent, total }),
      }
    )
      .then(() => setReplay({ ...replay, running: false }))
      .catch((error: Error) =>
        setReplay({ ...replay, running: false, ...(!abort.signal.aborted && { error: error.message }) })
      );
    res.status(202).json(replay);
  });
  app.post('/api/replay/stop', json, (_req, res) => {
    replayAbort?.abort();
    res.json({ ok: true });
  });

  // ---- Reports and SIEM configuration ----
  app.get('/api/report', (_req, res) => {
    const file = path.join(root, `${REPORT}.json`);
    res.json(fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null);
  });
  app.get('/api/report/download', (req, res) => {
    const format = oneOf(req.query.format, ['md', 'json'], 'format');
    const file = path.join(root, `${REPORT}.${format}`);
    if (!fs.existsSync(file)) throw new HttpError(404, 'No report yet. Run npm run cli:evaluate.');
    res.download(file);
  });
  app.get('/api/wazuh', (_req, res) => {
    const files: WazuhFile[] = ['ossec.conf', 'local_rules.xml', 'SETUP.md']
      .map((name) => ({ name, file: path.join(root, WAZUH_DIR, name) }))
      .filter(({ file }) => fs.existsSync(file))
      .map(({ name, file }) => ({ name, content: fs.readFileSync(file, 'utf8') }));
    res.json(files);
  });

  app.use('/api', (_req, _res, next) => next(new HttpError(404, 'No such endpoint.')));
  // Express recognises error handlers by their four parameters.
  const errors = (error: Error & { status?: number }, _req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) return next(error);
    res.status(error.status ?? 400).json({ error: error.message });
  };
  app.use(errors);

  // For sensors on other machines: the ingest route alone. A monitored host must not be able to
  // read alerts, change the settings or clear the feed.
  const ingest = express();
  ingest.disable('x-powered-by');
  ingest.post('/api/ingest/live', ...ingestRoute);
  ingest.use((_req, _res, next) => next(new HttpError(404, 'Only POST /api/ingest/live is served here.')));
  ingest.use(errors);

  return {
    app,
    ingest,
    live,
    close: () => {
      replayAbort?.abort();
      live?.close();
    },
  };
}
