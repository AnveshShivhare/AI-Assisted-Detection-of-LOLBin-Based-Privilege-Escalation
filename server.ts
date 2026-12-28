import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import {
  normalizeLegacySyntheticLinuxEvents,
  parseAuditdLog,
  parseUploadedAuditdOrLegacy,
  stripGroundTruth,
} from './src/core/auditdParser';
import {
  loadFrozenBundle,
  saveFrozenBundle,
  toBundleSummary,
  trainAndFreezeDualBundle,
  type LoadedFrozenBundle,
} from './src/core/bundle';
import {
  buildSanitizedAnomalyPayload,
  getThresholdForOperatingPoint,
} from './src/core/detectors';
import type {
  AuditdEvent,
  BenchmarkReport,
  BundleSummary,
  DataProvenance,
  DetectorType,
  OperatingPointKey,
  SanitizedAnomalyPayload,
  ScoredAuditdEvent,
  TriageMode,
} from './src/core/types';
import { SIEM_ALERTS_LOG_PATH, SiemAlertForwarder } from './src/siem/forwarder';
import { AuditdReplaySimulator } from './src/siem/replay';
import { isGeminiConfigured, runSocTriage } from './src/triage';

const ROOT_DIR = process.cwd();
const DATA_DIR = path.resolve(ROOT_DIR, 'data');
const REAL_DATA_DIR = path.resolve(DATA_DIR, 'real');
const MODELS_DIR = path.resolve(ROOT_DIR, 'models');
const REPORTS_DIR = path.resolve(ROOT_DIR, 'reports');
const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

function safeChildPath(baseDir: string, fileName: string): string | null {
  const base = path.resolve(baseDir);
  const resolved = path.resolve(base, path.basename(fileName));
  if (!resolved.startsWith(base + path.sep)) return null;
  return resolved;
}

// -----------------------------------------------------------------------------
// FROZEN v2 DUAL BUNDLE REGISTRY (ZERO REFIT AT INFERENCE)
// -----------------------------------------------------------------------------

const loadedBundles = new Map<string, LoadedFrozenBundle>();
const datasetCache = new Map<string, AuditdEvent[]>();
const siemForwarder = new SiemAlertForwarder();
const replaySimulator = new AuditdReplaySimulator();

function tryLoadV2Bundle(fileName: string): LoadedFrozenBundle | null {
  const full = safeChildPath(MODELS_DIR, fileName);
  if (!full || !fs.existsSync(full)) return null;
  if (loadedBundles.has(fileName)) return loadedBundles.get(fileName)!;
  try {
    const loaded = loadFrozenBundle(full);
    loadedBundles.set(fileName, loaded);
    return loaded;
  } catch {
    return null;
  }
}

function listV2Bundles(): BundleSummary[] {
  if (!fs.existsSync(MODELS_DIR)) return [];
  const files = fs.readdirSync(MODELS_DIR).filter((f) => f.endsWith('.json')).sort();
  const out: BundleSummary[] = [];
  for (const name of files) {
    const loaded = tryLoadV2Bundle(name);
    if (loaded) out.push(toBundleSummary(name, loaded));
  }
  out.sort((a, b) => {
    if (a.provenance !== b.provenance) return a.provenance === 'REAL_AUDITD' ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
  return out;
}

function ensureDefaultBundle(): { name: string; loaded: LoadedFrozenBundle } {
  const realName = 'real_auditd_bundle.json';
  const realLoaded = tryLoadV2Bundle(realName);
  if (realLoaded) return { name: realName, loaded: realLoaded };

  const synName = 'synthetic_reference_bundle.json';
  const synLoaded = tryLoadV2Bundle(synName);
  if (synLoaded) return { name: synName, loaded: synLoaded };

  // One-time bootstrap freeze of v2 dual bundle if absent or upgraded from v1
  const benignPath = path.join(DATA_DIR, 'benign_telemetry.json');
  if (!fs.existsSync(benignPath)) {
    throw new Error('No frozen v2 model bundle found and data/benign_telemetry.json is missing.');
  }
  const rawBenign = JSON.parse(fs.readFileSync(benignPath, 'utf-8'));
  const benignEvents = normalizeLegacySyntheticLinuxEvents(rawBenign);
  benignEvents.sort((a, b) => (Date.parse(a.timestamp) || 0) - (Date.parse(b.timestamp) || 0));

  const trained = trainAndFreezeDualBundle(benignEvents, {
    provenance: 'SYNTHETIC',
    trainingSource: 'benign_telemetry.json',
    windowSize: 3,
    windowScope: 'session',
    nEstimators: 150,
    randomState: 42,
    description:
      'Bootstrap frozen SYNTHETIC Linux Semi-Supervised Novelty Detection dual bundle (150-tree iForest + 150-tree oblique EIF, zero-refit at inference).',
  });
  const synPath = path.join(MODELS_DIR, synName);
  saveFrozenBundle(trained.bundle, synPath);
  loadedBundles.set(synName, trained);
  return { name: synName, loaded: trained };
}

function resolveBundle(requestedName?: string): { name: string; loaded: LoadedFrozenBundle } {
  if (requestedName) {
    const safeName = path.basename(requestedName);
    const loaded = tryLoadV2Bundle(safeName);
    if (loaded) return { name: safeName, loaded };
  }
  return ensureDefaultBundle();
}

function listAuditdLogs(): Array<{ id: string; fullPath: string }> {
  const results: Array<{ id: string; fullPath: string }> = [];
  if (fs.existsSync(REAL_DATA_DIR)) {
    for (const f of fs.readdirSync(REAL_DATA_DIR).filter((x) => x.endsWith('.log')).sort()) {
      const full = safeChildPath(REAL_DATA_DIR, f);
      if (full) results.push({ id: `real/${f}`, fullPath: full });
    }
  }
  if (fs.existsSync(DATA_DIR)) {
    for (const f of fs.readdirSync(DATA_DIR).filter((x) => x.endsWith('.log')).sort()) {
      const full = safeChildPath(DATA_DIR, f);
      if (full) results.push({ id: f, fullPath: full });
    }
  }
  return results;
}

function listLegacyJsonDatasets(): string[] {
  if (!fs.existsSync(DATA_DIR)) return [];
  const files = fs
    .readdirSync(DATA_DIR)
    .filter((f) => f.endsWith('.json') && f !== 'siem_alerts.json' && f !== 'sysmon.json')
    .sort();
  if (files.includes('full_evaluation_dataset.json')) {
    files.splice(files.indexOf('full_evaluation_dataset.json'), 1);
    files.unshift('full_evaluation_dataset.json');
  }
  return files;
}

function parseOp(val: unknown): OperatingPointKey {
  if (val === 'fpr_05pct' || val === 'fpr_01pct' || val === 'default_050') return val;
  return 'fpr_1pct';
}

function parseDetector(val: unknown): DetectorType {
  return val === 'eif' ? 'eif' : 'iforest';
}

function parseTriageMode(val: unknown): TriageMode {
  if (val === 'gemini-3.5-flash-lite' || val === 'gemini-helium') return val;
  return 'offline';
}

// -----------------------------------------------------------------------------
// EXPRESS SERVER
// -----------------------------------------------------------------------------

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '15mb' }));

  const active = ensureDefaultBundle();
  console.log(
    `[AuditShield EDR] Loaded frozen dual bundle ${active.name} (${active.loaded.bundle.provenance}, iForest=${active.loaded.iforest.nEstimators}, EIF=${active.loaded.eif.nEstimators}, SHA=${active.loaded.bundle.integrity_sha256.slice(0, 12)})`
  );

  // 1. Sources & active frozen bundle metadata
  app.get('/api/sources', (_req, res) => {
    const current = ensureDefaultBundle();
    res.json({
      available_logs: listAuditdLogs().map((l) => l.id),
      available_legacy_json: listLegacyJsonDatasets(),
      available_bundles: listV2Bundles(),
      active_bundle: toBundleSummary(current.name, current.loaded),
      gemini_configured: isGeminiConfigured(),
      siem_stats: siemForwarder.getStats(),
      replay_status: replaySimulator.getStatus(),
    });
  });

  app.get('/api/bundle', (req, res) => {
    const name = typeof req.query.name === 'string' ? req.query.name : undefined;
    const current = resolveBundle(name);
    res.json(toBundleSummary(current.name, current.loaded));
  });

  // 2. Option B Live EDR -> SIEM Stream Ingestion
  app.post('/api/ingest/live', async (req, res) => {
    try {
      const body = req.body || {};
      let rawLines: string[] = [];
      if (Array.isArray(body.lines)) {
        rawLines = body.lines.map(String);
      } else if (typeof body.line === 'string') {
        rawLines = body.line.split(/\r?\n/);
      } else if (typeof body.raw === 'string') {
        rawLines = body.raw.split(/\r?\n/);
      } else {
        return res.status(400).json({ error: 'Expected "line", "lines" array, or "raw" auditd text.' });
      }

      const resolved = resolveBundle(typeof body.bundleName === 'string' ? body.bundleName : undefined);
      const provenance: DataProvenance =
        body.provenance === 'REAL_AUDITD' ? 'REAL_AUDITD' : body.provenance === 'SYNTHETIC' ? 'SYNTHETIC' : resolved.loaded.bundle.provenance;

      const result = await siemForwarder.ingestRawLines(rawLines, resolved.loaded, {
        host: typeof body.host === 'string' ? body.host : 'srv-linux-live',
        provenance,
        detector: parseDetector(body.detector),
        operatingPoint: parseOp(body.operating_point),
        triageMode: parseTriageMode(body.triage_mode),
        flush: body.flush !== false,
      });

      return res.json(result);
    } catch (err) {
      console.error('[AuditShield EDR] Live ingest error:', err);
      return res.status(500).json({ error: 'Failed to ingest auditd lines' });
    }
  });

  // 3. Server-Sent Events (SSE) real-time SIEM alert stream
  app.get('/api/siem/stream', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders();

    const unregister = siemForwarder.registerSseClient(res);
    req.on('close', unregister);
  });

  app.get('/api/siem/alerts', (req, res) => {
    const limit = Math.min(200, Math.max(1, parseInt(String(req.query.limit || '100'), 10) || 100));
    res.json({
      alerts: siemForwarder.getRecentAlerts(limit),
      delivery_log: siemForwarder.getDeliveryLog(40),
      stats: siemForwarder.getStats(),
      webhook: siemForwarder.getWebhookConfig(),
      replay: replaySimulator.getStatus(),
    });
  });

  app.delete('/api/siem/alerts', (_req, res) => {
    replaySimulator.stop();
    siemForwarder.clearAlerts();
    res.json({ ok: true, stats: siemForwarder.getStats() });
  });

  app.get('/api/siem/alerts/download', (_req, res) => {
    if (!fs.existsSync(SIEM_ALERTS_LOG_PATH)) {
      res.setHeader('Content-Type', 'application/x-ndjson');
      res.setHeader('Content-Disposition', 'attachment; filename="siem_alerts.json"');
      return res.send('');
    }
    res.setHeader('Content-Type', 'application/x-ndjson');
    res.setHeader('Content-Disposition', 'attachment; filename="siem_alerts.json"');
    return res.sendFile(SIEM_ALERTS_LOG_PATH);
  });

  app.get('/api/siem/config', (_req, res) => {
    res.json(siemForwarder.getWebhookConfig());
  });

  app.post('/api/siem/config', (req, res) => {
    const body = req.body || {};
    const outcome = siemForwarder.setWebhookConfig({
      enabled: Boolean(body.enabled),
      url: typeof body.url === 'string' ? body.url : '',
      timeout_ms: body.timeout_ms,
      max_retries: body.max_retries,
    });
    if (!outcome.ok) {
      return res.status(400).json({ error: outcome.error, config: outcome.config });
    }
    return res.json({ ok: true, config: outcome.config });
  });

  // 4. Built-in Real-Time Log Replay Simulator
  app.post('/api/replay/start', (req, res) => {
    const body = req.body || {};
    const status = replaySimulator.start(
      siemForwarder,
      () => resolveBundle(typeof body.bundleName === 'string' ? body.bundleName : undefined).loaded,
      {
        eventsPerSec: Number(body.eventsPerSec ?? 2) || 2,
        detector: parseDetector(body.detector),
        operatingPoint: parseOp(body.operatingPoint),
        triageMode: parseTriageMode(body.triageMode),
      }
    );
    res.json(status);
  });

  app.post('/api/replay/stop', (_req, res) => {
    const status = replaySimulator.stop();
    siemForwarder.broadcastEvent('replay_status', status);
    res.json(status);
  });

  app.get('/api/replay/status', (_req, res) => {
    res.json(replaySimulator.getStatus());
  });

  // 5. Batch Log Triage (Zero-Refit Dual iForest / EIF Scoring)
  app.post('/api/batch/score', (req, res) => {
    try {
      const body = req.body || {};
      const sourceType =
        body.sourceType === 'auditd' || body.sourceType === 'upload' ? body.sourceType : 'synthetic';
      const selectedFile = typeof body.selectedFile === 'string' ? body.selectedFile : '';
      const uploadedContent = typeof body.uploadedContent === 'string' ? body.uploadedContent : '';
      const detector = parseDetector(body.detector);
      const operatingPoint = parseOp(body.operatingPoint);
      const maxEvents = Math.min(3000, Math.max(10, parseInt(String(body.maxEvents ?? 1000), 10) || 1000));

      const resolved = resolveBundle(typeof body.bundleName === 'string' ? body.bundleName : undefined);
      const { extractor, iforest, eif } = resolved.loaded;
      const activeModel = detector === 'eif' ? eif : iforest;
      const thresholdUsed = getThresholdForOperatingPoint(activeModel.thresholds, operatingPoint);

      let events: AuditdEvent[] = [];
      let labelSource = '';
      let provenance: DataProvenance = 'SYNTHETIC';

      if (sourceType === 'upload') {
        const parsed = parseUploadedAuditdOrLegacy(uploadedContent, 'srv-linux-uploaded');
        events = parsed.events;
        provenance = parsed.provenance;
        labelSource = `Uploaded ${parsed.format} (${events.length} events)`;
      } else if (sourceType === 'auditd') {
        const match = listAuditdLogs().find((l) => l.id === selectedFile);
        if (!match) {
          return res.status(404).json({ error: `Auditd log not found: ${selectedFile}` });
        }
        const cacheKey = `auditd:${match.id}`;
        if (!datasetCache.has(cacheKey)) {
          datasetCache.set(
            cacheKey,
            parseAuditdLog(fs.readFileSync(match.fullPath, 'utf-8'), 'ubuntu-lab', 'REAL_AUDITD')
          );
        }
        events = datasetCache.get(cacheKey)!;
        provenance = 'REAL_AUDITD';
        labelSource = `${match.id} (${events.length} events)`;
      } else {
        const allowed = listLegacyJsonDatasets();
        const safeName = path.basename(selectedFile || allowed[0] || '');
        if (!safeName || !allowed.includes(safeName)) {
          return res.status(404).json({ error: `Dataset not found: ${safeName}` });
        }
        const cacheKey = `syn:${safeName}`;
        if (!datasetCache.has(cacheKey)) {
          const raw = JSON.parse(fs.readFileSync(path.join(DATA_DIR, safeName), 'utf-8'));
          datasetCache.set(cacheKey, normalizeLegacySyntheticLinuxEvents(raw));
        }
        events = datasetCache.get(cacheKey)!;
        provenance = 'SYNTHETIC';
        labelSource = `${safeName} (${events.length} Linux events)`;
      }

      const sliced = events.slice(0, maxEvents).map(stripGroundTruth);
      if (sliced.length === 0) {
        return res.json({
          source_label: labelSource,
          provenance,
          detector,
          operating_point: operatingPoint,
          threshold_used: thresholdUsed,
          bundle: toBundleSummary(resolved.name, resolved.loaded),
          events: [],
          stats: { total_events: 0, flagged_count: 0, normal_count: 0, peak_score: 0 },
        });
      }

      const { X, metadataList } = extractor.transform(sliced);
      const ifScores = iforest.score(X).scores;
      const eifScores = eif.score(X).scores;

      let flaggedCount = 0;
      let peakScore = 0;
      const scoredEvents: ScoredAuditdEvent[] = sliced.map((ev, idx) => {
        const sIf = ifScores[idx] ?? 0;
        const sEif = eifScores[idx] ?? 0;
        const activeScore = detector === 'eif' ? sEif : sIf;
        const flagged = activeScore >= thresholdUsed;
        if (flagged) flaggedCount++;
        if (activeScore > peakScore) peakScore = activeScore;
        return {
          ...ev,
          _index: idx,
          _score_iforest: Number(sIf.toFixed(4)),
          _score_eif: Number(sEif.toFixed(4)),
          _active_score: Number(activeScore.toFixed(4)),
          _flagged: flagged,
          _threshold_used: thresholdUsed,
          _top_deviations: activeModel.extractFeatureDeviations(X[idx], 5),
          _sliding_window_commands: metadataList[idx]?.sliding_window_commands || [],
        };
      });

      return res.json({
        source_label: labelSource,
        provenance,
        detector,
        operating_point: operatingPoint,
        threshold_used: thresholdUsed,
        bundle: toBundleSummary(resolved.name, resolved.loaded),
        events: scoredEvents,
        stats: {
          total_events: scoredEvents.length,
          flagged_count: flaggedCount,
          normal_count: scoredEvents.length - flaggedCount,
          peak_score: Number(peakScore.toFixed(4)),
        },
      });
    } catch (err) {
      console.error('[AuditShield EDR] Batch scoring error:', err);
      return res.status(500).json({ error: 'Batch scoring failed' });
    }
  });

  // 6. Hardened SOC Triage Endpoint (Offline Rules or Server-Side Gemini)
  app.post('/api/triage', async (req, res) => {
    try {
      const body = req.body || {};
      const payload = body.payload as SanitizedAnomalyPayload | undefined;
      if (!payload || typeof payload !== 'object') {
        return res.status(400).json({ error: 'Missing anomaly payload' });
      }
      const mode = parseTriageMode(body.mode);
      if ((mode === 'gemini-3.5-flash-lite' || mode === 'gemini-helium') && !isGeminiConfigured()) {
        return res.status(503).json({
          error: `GEMINI_API_KEY is not configured on the server for ${mode}. Select Offline Deterministic MITRE Rules or configure GEMINI_API_KEY server-side.`,
        });
      }

      const result = await runSocTriage(payload, mode);
      return res.json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'SOC triage failed';
      return res.status(502).json({ error: msg });
    }
  });

  // 7. Segregated Academic Benchmark Reports (REAL_AUDITD vs SYNTHETIC)
  app.get('/api/reports', (_req, res) => {
    const readReport = (file: string): BenchmarkReport | null => {
      const full = safeChildPath(REPORTS_DIR, file);
      if (!full || !fs.existsSync(full)) return null;
      try {
        return JSON.parse(fs.readFileSync(full, 'utf-8')) as BenchmarkReport;
      } catch {
        return null;
      }
    };
    res.json({
      real_auditd: readReport('benchmark_report.json'),
      synthetic: readReport('benchmark_report_synthetic.json'),
      markdown_available: {
        real_auditd: fs.existsSync(path.join(REPORTS_DIR, 'benchmark_report.md')),
        synthetic: fs.existsSync(path.join(REPORTS_DIR, 'benchmark_report_synthetic.md')),
      },
    });
  });

  app.get('/api/reports/download/:provenance/:format', (req, res) => {
    const prov = req.params.provenance === 'real_auditd' ? 'real_auditd' : 'synthetic';
    const fmt = req.params.format === 'md' ? 'md' : 'json';
    const fileName =
      prov === 'real_auditd' ? `benchmark_report.${fmt}` : `benchmark_report_synthetic.${fmt}`;
    const full = safeChildPath(REPORTS_DIR, fileName);
    if (!full || !fs.existsSync(full)) {
      return res.status(404).json({ error: `Report not found: ${fileName}` });
    }
    res.setHeader('Content-Type', fmt === 'md' ? 'text/markdown; charset=utf-8' : 'application/json');
    res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
    return res.sendFile(full);
  });

  // Export helper sanity usage check
  void buildSanitizedAnomalyPayload;

  // Frontend serving: Vite middleware in dev (with zero-WebSocket shim), static dist in prod
  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false, ws: false },
      appType: 'spa',
    });

    app.get('/@vite/client', (_req, res) => {
      res.type('application/javascript').send(`
const sheetsMap = new Map();
export function updateStyle(id, content) {
  let style = sheetsMap.get(id);
  if (!style) {
    style = document.createElement('style');
    style.setAttribute('type', 'text/css');
    style.setAttribute('data-vite-dev-id', id);
    style.textContent = content;
    document.head.appendChild(style);
    sheetsMap.set(id, style);
  } else {
    style.textContent = content;
  }
}
export function removeStyle(id) {
  const style = sheetsMap.get(id);
  if (style) {
    document.head.removeChild(style);
    sheetsMap.delete(id);
  }
}
export function createHotContext() {
  return {
    data: {},
    accept() {},
    acceptExports() {},
    dispose() {},
    prune() {},
    decline() {},
    invalidate() {},
    on() {},
    off() {},
    send() {},
  };
}
export function injectQuery(url) { return url; }
export class ErrorOverlay extends HTMLElement {}
`);
    });

    app.use(vite.middlewares);
  } else {
    const distDir = path.join(ROOT_DIR, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[AuditShield EDR] Server running at http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('[AuditShield EDR] Fatal startup error:', err);
  process.exit(1);
});
