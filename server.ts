import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import {
  normalizeSyntheticEvents,
  parseAuditdLog,
  parseUploadedTelemetry,
} from './src/lib/pipeline/telemetry';
import {
  loadFrozenBundle,
  saveFrozenBundle,
  trainAndFreezeBundle,
  type LoadedFrozenPipeline,
} from './src/lib/pipeline/bundle';
import { explainAnomaly } from './src/lib/pipeline/explainer';
import type {
  AnomalyPayload,
  BundleListItem,
  DataProvenance,
  PipelineModelInfo,
  ScoredEvent,
  TelemetryEvent,
} from './src/lib/pipeline/types';

const ROOT_DIR = process.cwd();
const DATA_DIR = path.join(ROOT_DIR, 'data');
const REAL_DATA_DIR = path.join(DATA_DIR, 'real');
const MODELS_DIR = path.join(ROOT_DIR, 'models');
const RESULTS_DIR = path.join(ROOT_DIR, 'evaluation', 'results');
const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

// -----------------------------------------------------------------------------
// FROZEN ZERO-REFIT BUNDLE REGISTRY (NEVER REFITS ON INFERENCE REQUESTS)
// -----------------------------------------------------------------------------

const loadedBundles = new Map<string, LoadedFrozenPipeline>();
const datasetCache = new Map<string, TelemetryEvent[]>();

function listBundles(): BundleListItem[] {
  if (!fs.existsSync(MODELS_DIR)) return [];
  const files = fs
    .readdirSync(MODELS_DIR)
    .filter((f) => f.endsWith('.json'))
    .sort();

  const items: BundleListItem[] = [];
  for (const name of files) {
    try {
      const loaded = getOrLoadBundle(name);
      items.push({
        name,
        provenance: loaded.bundle.provenance,
        trained_at: loaded.bundle.trained_at,
        benign_training_events: loaded.bundle.training_event_count,
        feature_count: loaded.bundle.extractor_state.featureNames.length,
        window_size: loaded.bundle.extractor_state.windowSize,
        sha256_short: loaded.bundle.integrity_sha256.slice(0, 12),
      });
    } catch {
      // Ignore unreadable or corrupted bundle files
    }
  }
  // Prefer REAL_AUDITD bundles first
  items.sort((a, b) => {
    if (a.provenance !== b.provenance) {
      return a.provenance === 'REAL_AUDITD' ? -1 : 1;
    }
    return a.name.localeCompare(b.name);
  });
  return items;
}

function getOrLoadBundle(bundleName: string): LoadedFrozenPipeline {
  const safeName = path.basename(bundleName);
  if (loadedBundles.has(safeName)) return loadedBundles.get(safeName)!;
  const fullPath = path.join(MODELS_DIR, safeName);
  const loaded = loadFrozenBundle(fullPath);
  loadedBundles.set(safeName, loaded);
  return loaded;
}

function ensureDefaultBundle(): { name: string; loaded: LoadedFrozenPipeline } {
  const realPath = path.join(MODELS_DIR, 'real_auditd_bundle.json');
  if (fs.existsSync(realPath)) {
    return { name: 'real_auditd_bundle.json', loaded: getOrLoadBundle('real_auditd_bundle.json') };
  }

  const synName = 'synthetic_reference_bundle.json';
  const synPath = path.join(MODELS_DIR, synName);
  if (fs.existsSync(synPath)) {
    return { name: synName, loaded: getOrLoadBundle(synName) };
  }

  // One-time bootstrap freeze only if no bundle file exists on disk yet
  const benignPath = path.join(DATA_DIR, 'benign_telemetry.json');
  if (!fs.existsSync(benignPath)) {
    throw new Error('No frozen model bundle found and data/benign_telemetry.json is missing.');
  }
  const rawBenign = JSON.parse(fs.readFileSync(benignPath, 'utf-8'));
  const benignEvents = normalizeSyntheticEvents(rawBenign).filter(
    (e) => (e.os_type || '').toLowerCase() === 'linux'
  );
  const splitIdx = Math.max(1, Math.floor(benignEvents.length * 0.7));
  const trained = trainAndFreezeBundle(benignEvents.slice(0, splitIdx), {
    provenance: 'SYNTHETIC',
    trainingSource: 'benign_telemetry.json',
    windowSize: 3,
    nEstimators: 150,
    contamination: 0.025,
    randomState: 42,
    holdoutCount: benignEvents.length - splitIdx,
    description: 'Bootstrap frozen SYNTHETIC Linux reference bundle (zero-refit at inference).',
  });
  saveFrozenBundle(trained.bundle, synPath);
  loadedBundles.set(synName, trained);
  return { name: synName, loaded: trained };
}

function toModelInfo(bundleName: string, loaded: LoadedFrozenPipeline): PipelineModelInfo {
  const { bundle, extractor, detector } = loaded;
  return {
    n_estimators: detector.nEstimators,
    contamination: detector.contamination,
    window_size: extractor.windowSize,
    benign_training_events: bundle.training_event_count,
    feature_count: bundle.extractor_state.featureNames.length,
    provenance: bundle.provenance,
    bundle_name: bundleName,
    bundle_sha256: bundle.integrity_sha256,
    trained_at: bundle.trained_at,
    nlp_method: bundle.extractor_state.nlpMethod,
    zero_refit_enforced: extractor.isFrozen && detector.isFrozen,
  };
}

function resolveActiveBundle(requested?: string): { name: string; loaded: LoadedFrozenPipeline } {
  if (requested) {
    const safeName = path.basename(requested);
    const fullPath = path.join(MODELS_DIR, safeName);
    if (fs.existsSync(fullPath)) {
      return { name: safeName, loaded: getOrLoadBundle(safeName) };
    }
  }
  return ensureDefaultBundle();
}

function listAuditdLogs(): Array<{ id: string; fullPath: string }> {
  const results: Array<{ id: string; fullPath: string }> = [];
  if (fs.existsSync(REAL_DATA_DIR)) {
    for (const f of fs.readdirSync(REAL_DATA_DIR).filter((x) => x.endsWith('.log')).sort()) {
      results.push({ id: `real/${f}`, fullPath: path.join(REAL_DATA_DIR, f) });
    }
  }
  if (fs.existsSync(DATA_DIR)) {
    for (const f of fs.readdirSync(DATA_DIR).filter((x) => x.endsWith('.log')).sort()) {
      results.push({ id: f, fullPath: path.join(DATA_DIR, f) });
    }
  }
  return results;
}

function listJsonDatasets(): string[] {
  if (!fs.existsSync(DATA_DIR)) return [];
  const files = fs
    .readdirSync(DATA_DIR)
    .filter((f) => f.endsWith('.json'))
    .sort();
  if (files.includes('full_evaluation_dataset.json')) {
    files.splice(files.indexOf('full_evaluation_dataset.json'), 1);
    files.unshift('full_evaluation_dataset.json');
  }
  return files;
}

function loadDatasetEvents(
  sourceType: 'synthetic' | 'auditd' | 'upload',
  selectedFile: string,
  uploadedContent: string | undefined,
  maxEvents: number
): { events: TelemetryEvent[]; provenance: string; datasetProvenance: DataProvenance | 'UPLOADED' } {
  let events: TelemetryEvent[] = [];
  let provenance = 'Unknown';
  let datasetProvenance: DataProvenance | 'UPLOADED' = 'SYNTHETIC';

  if (sourceType === 'upload') {
    if (!uploadedContent || !uploadedContent.trim()) {
      return {
        events: [],
        provenance: 'Awaiting uploaded auditd .log file',
        datasetProvenance: 'UPLOADED',
      };
    }
    const parsed = parseUploadedTelemetry(uploadedContent);
    events = parsed.events;
    const isReal = parsed.format === 'AUDITD LOG';
    datasetProvenance = isReal ? 'REAL_AUDITD' : 'UPLOADED';
    provenance = `Uploaded ${parsed.format} (${events.length} events)`;
  } else if (sourceType === 'auditd') {
    const allowedLogs = listAuditdLogs();
    const match = allowedLogs.find((item) => item.id === selectedFile);
    if (!match) {
      return {
        events: [],
        provenance: `Log file not found: ${selectedFile || 'none'}`,
        datasetProvenance: 'REAL_AUDITD',
      };
    }
    const cacheKey = `auditd:${match.id}`;
    if (!datasetCache.has(cacheKey)) {
      const content = fs.readFileSync(match.fullPath, 'utf-8');
      datasetCache.set(cacheKey, parseAuditdLog(content, 'srv-linux-live', false));
    }
    events = datasetCache.get(cacheKey)!;
    datasetProvenance = 'REAL_AUDITD';
    provenance = `${match.id} (${events.length} events)`;
  } else {
    const allowed = listJsonDatasets();
    const safeName = path.basename(selectedFile || allowed[0] || '');
    if (!safeName || !allowed.includes(safeName)) {
      return {
        events: [],
        provenance: `Dataset not found: ${safeName || 'none'}`,
        datasetProvenance: 'SYNTHETIC',
      };
    }
    const cacheKey = `synthetic:${safeName}`;
    if (!datasetCache.has(cacheKey)) {
      const raw = JSON.parse(fs.readFileSync(path.join(DATA_DIR, safeName), 'utf-8'));
      datasetCache.set(cacheKey, normalizeSyntheticEvents(raw));
    }
    events = datasetCache.get(cacheKey)!;
    datasetProvenance = 'SYNTHETIC';
    provenance = `${safeName} (${events.length} events)`;
  }

  const sliced = maxEvents > 0 && events.length > maxEvents ? events.slice(0, maxEvents) : events;
  return { events: sliced, provenance, datasetProvenance };
}

// -----------------------------------------------------------------------------
// EXPRESS APP & API ROUTES
// -----------------------------------------------------------------------------

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '15mb' }));

  const active = ensureDefaultBundle();
  console.log(
    `[AI-EDR] Loaded frozen bundle ${active.name} (${active.loaded.bundle.provenance}, ${active.loaded.detector.nEstimators} trees, ${active.loaded.bundle.training_event_count} benign events, zero-refit=${active.loaded.extractor.isFrozen && active.loaded.detector.isFrozen})`
  );

  app.get('/api/sources', (_req, res) => {
    const current = ensureDefaultBundle();
    const bundles = listBundles();
    res.json({
      available_logs: listAuditdLogs().map((l) => l.id),
      available_json: listJsonDatasets(),
      available_bundles: bundles,
      active_bundle: current.name,
      model_info: toModelInfo(current.name, current.loaded),
      server_llm_providers: {
        openai: Boolean(process.env.OPENAI_API_KEY),
        groq: Boolean(process.env.GROQ_API_KEY),
        anthropic: Boolean(process.env.ANTHROPIC_API_KEY),
      },
    });
  });

  app.post('/api/telemetry/score', (req, res) => {
    try {
      const body = req.body || {};
      const sourceType =
        body.sourceType === 'auditd' || body.sourceType === 'upload'
          ? body.sourceType
          : 'synthetic';
      const selectedFile = typeof body.selectedFile === 'string' ? body.selectedFile : '';
      const bundleName = typeof body.bundleName === 'string' ? body.bundleName : undefined;
      const uploadedContent =
        typeof body.uploadedContent === 'string' ? body.uploadedContent : undefined;
      const threshold = Math.min(
        0.95,
        Math.max(0.05, Number(body.threshold ?? 0.5) || 0.5)
      );
      const maxEvents = Math.min(
        5000,
        Math.max(10, parseInt(String(body.maxEvents ?? 5000), 10) || 5000)
      );

      const resolved = resolveActiveBundle(bundleName);
      const { extractor, detector } = resolved.loaded;
      const modelInfo = toModelInfo(resolved.name, resolved.loaded);

      const { events, provenance, datasetProvenance } = loadDatasetEvents(
        sourceType,
        selectedFile,
        uploadedContent,
        maxEvents
      );

      if (events.length === 0) {
        return res.json({
          provenance,
          dataset_provenance: datasetProvenance,
          model_info: modelInfo,
          events: [],
          stats: {
            total_events: 0,
            flagged_count: 0,
            normal_count: 0,
            peak_score: 0,
            highest_anomaly_index: 0,
          },
        });
      }

      // Strictly zero-refit inference on frozen bundle
      const { X, metadataList } = extractor.transform(events, 'window');
      const { scores } = detector.predictAnomaly(X);

      let flaggedCount = 0;
      let peakScore = 0;
      let highestIdx = 0;

      const scoredEvents: ScoredEvent[] = events.map((ev, idx) => {
        const scoreVal = scores[idx] ?? 0;
        const flagged = scoreVal >= threshold;
        if (flagged) flaggedCount++;
        if (scoreVal > peakScore) {
          peakScore = scoreVal;
          highestIdx = idx;
        }
        return {
          ...ev,
          _index: idx,
          _computed_score: Number(scoreVal.toFixed(4)),
          _flagged: flagged,
          _top_deviations: detector.extractFeatureDeviations(X[idx], 5),
          _sliding_window_commands: metadataList[idx]?.sliding_window_commands || [],
        };
      });

      return res.json({
        provenance,
        dataset_provenance: datasetProvenance,
        model_info: modelInfo,
        events: scoredEvents,
        stats: {
          total_events: scoredEvents.length,
          flagged_count: flaggedCount,
          normal_count: scoredEvents.length - flaggedCount,
          peak_score: Number(peakScore.toFixed(4)),
          highest_anomaly_index: highestIdx,
        },
      });
    } catch (err) {
      console.error('[AI-EDR] Scoring error:', err);
      return res.status(500).json({ error: 'Failed to score telemetry stream' });
    }
  });

  app.post('/api/explain', async (req, res) => {
    try {
      const body = req.body || {};
      const payload = body.payload as AnomalyPayload | undefined;
      if (!payload || typeof payload !== 'object') {
        return res.status(400).json({ error: 'Missing anomaly payload' });
      }
      const providerMode =
        body.providerMode === 'openai' || body.providerMode === 'groq'
          ? body.providerMode
          : 'offline';

      const explanation = await explainAnomaly(payload, providerMode);
      return res.json(explanation);
    } catch (err) {
      console.error('[AI-EDR] Attribution error:', err);
      return res.status(500).json({ error: 'Failed to generate SOC attribution' });
    }
  });

  app.get('/api/benchmarks', (_req, res) => {
    const readJsonIfExists = (filename: string) => {
      const p = path.join(RESULTS_DIR, filename);
      if (!fs.existsSync(p)) return null;
      try {
        return JSON.parse(fs.readFileSync(p, 'utf-8'));
      } catch {
        return null;
      }
    };

    const realSummary = readJsonIfExists('evaluation_summary_real.json');
    const syntheticCliSummary = readJsonIfExists('evaluation_summary_synthetic.json');
    const legacySyntheticSummary = readJsonIfExists('evaluation_summary.json');

    res.json({
      real_auditd: realSummary,
      synthetic: syntheticCliSummary,
      legacy_summary: legacySyntheticSummary,
      summary: realSummary || syntheticCliSummary || legacySyntheticSummary,
      figures: {
        isolated_vs_sliding_window: fs.existsSync(
          path.join(RESULTS_DIR, 'isolated_vs_sliding_window.png')
        ),
        tier_performance_benchmark: fs.existsSync(
          path.join(RESULTS_DIR, 'tier_performance_benchmark.png')
        ),
      },
    });
  });

  const ALLOWED_FIGURES = new Set([
    'isolated_vs_sliding_window.png',
    'tier_performance_benchmark.png',
  ]);

  app.get('/api/results-assets/:filename', (req, res) => {
    const safeName = path.basename(req.params.filename || '');
    if (!ALLOWED_FIGURES.has(safeName)) {
      return res.status(404).json({ error: 'Asset not found' });
    }
    const fullPath = path.join(RESULTS_DIR, safeName);
    if (!fs.existsSync(fullPath)) {
      return res.status(404).json({ error: 'Asset not found' });
    }
    return res.sendFile(fullPath);
  });

  // Frontend serving: Vite middleware in dev, static dist in production
  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false, ws: false },
      appType: 'spa',
    });

    // HMR is disabled in this environment; serve a zero-WebSocket @vite/client shim
    // so CSS injection (updateStyle) and React modules run without WebSocket errors.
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
    console.log(`[AI-EDR] Server running at http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('[AI-EDR] Fatal startup error:', err);
  process.exit(1);
});
