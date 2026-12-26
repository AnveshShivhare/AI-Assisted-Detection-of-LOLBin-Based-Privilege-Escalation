import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { TelemetryFeatureExtractor } from './featureExtractor';
import { AnomalyDetector, percentile } from './isolationForest';
import type { DataProvenance, FrozenModelBundle, TelemetryEvent } from './types';

function computeBundleDigest(bundleWithoutDigest: Omit<FrozenModelBundle, 'integrity_sha256'>): string {
  const canonical = JSON.stringify(bundleWithoutDigest);
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export interface TrainBundleOptions {
  provenance: DataProvenance;
  trainingSource: string;
  windowSize?: number;
  nEstimators?: number;
  contamination?: number;
  randomState?: number;
  holdoutCount?: number;
  includeReconAblation?: boolean;
  description?: string;
}

export interface LoadedFrozenPipeline {
  bundle: FrozenModelBundle;
  extractor: TelemetryFeatureExtractor;
  detector: AnomalyDetector;
}

/**
 * Fits an unsupervised Isolation Forest pipeline strictly on benign events and freezes
 * the entire state (TruncatedSVD basis, lineage tables, scaler, trees, OS threshold)
 * with a SHA-256 integrity digest.
 */
export function trainAndFreezeBundle(
  benignEvents: TelemetryEvent[],
  options: TrainBundleOptions
): LoadedFrozenPipeline {
  if (benignEvents.length === 0) {
    throw new Error('Cannot train frozen bundle on an empty benign baseline.');
  }

  const windowSize = options.windowSize ?? 3;
  const nEstimators = options.nEstimators ?? 150;
  const contamination = options.contamination ?? 0.025;
  const randomState = options.randomState ?? 42;

  const extractor = new TelemetryFeatureExtractor({
    windowSize,
    includeReconAblation: Boolean(options.includeReconAblation),
  });
  extractor.fit(benignEvents);

  const { X: XBenign, featureNames } = extractor.transform(benignEvents, 'window');
  const detector = new AnomalyDetector(contamination, nEstimators, randomState);
  detector.fitUnsupervised(XBenign, featureNames);

  const trainPred = detector.predictAnomaly(XBenign);
  const scores = trainPred.scores;
  const fprAt050 =
    scores.length > 0 ? scores.filter((s) => s >= 0.5).length / scores.length : 0;

  const hasWin = benignEvents.some((e) => (e.os_type || '').toLowerCase() === 'windows');
  const osScope = hasWin ? 'mixed' : 'linux_only';

  const unsignedBundle: Omit<FrozenModelBundle, 'integrity_sha256'> = {
    schema_version: '1.0.0',
    provenance: options.provenance,
    trained_at: new Date().toISOString(),
    training_source: options.trainingSource,
    training_event_count: benignEvents.length,
    holdout_event_count: options.holdoutCount ?? 0,
    os_scope: osScope,
    description:
      options.description ||
      `Frozen unsupervised Isolation Forest bundle (${options.provenance}, N=${windowSize}, ${nEstimators} trees).`,
    extractor_state: extractor.serializeState(),
    detector_state: detector.serializeState(),
    benign_train_distribution: {
      min: Number(Math.min(...scores).toFixed(4)),
      median: Number(percentile(scores, 50).toFixed(4)),
      p90: Number(percentile(scores, 90).toFixed(4)),
      p95: Number(percentile(scores, 95).toFixed(4)),
      p99: Number(percentile(scores, 99).toFixed(4)),
      max: Number(Math.max(...scores).toFixed(4)),
      fpr_at_050: Number(fprAt050.toFixed(4)),
    },
  };

  const integrity_sha256 = computeBundleDigest(unsignedBundle);
  const bundle: FrozenModelBundle = {
    ...unsignedBundle,
    integrity_sha256,
  };

  extractor.freeze();
  detector.freeze();

  return { bundle, extractor, detector };
}

export function saveFrozenBundle(bundle: FrozenModelBundle, filePath: string): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(bundle), 'utf-8');
}

export function loadFrozenBundle(filePath: string): LoadedFrozenPipeline {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Frozen model bundle not found: ${filePath}`);
  }
  const raw = JSON.parse(fs.readFileSync(filePath, 'utf-8')) as FrozenModelBundle;
  if (!raw || typeof raw !== 'object' || !raw.integrity_sha256) {
    throw new Error(`Invalid frozen model bundle format: ${filePath}`);
  }

  const { integrity_sha256, ...unsignedPart } = raw;
  const expectedDigest = computeBundleDigest(unsignedPart);
  if (expectedDigest !== integrity_sha256) {
    throw new Error(
      `Bundle integrity check failed for ${path.basename(filePath)}: expected ${expectedDigest.slice(0, 12)}…, got ${integrity_sha256.slice(0, 12)}…`
    );
  }

  const extractor = TelemetryFeatureExtractor.fromSerializedState(raw.extractor_state, true);
  const detector = AnomalyDetector.fromSerializedState(raw.detector_state, true);

  return { bundle: raw, extractor, detector };
}

export function verifyBundleIntegrity(bundle: FrozenModelBundle): boolean {
  const { integrity_sha256, ...unsignedPart } = bundle;
  return computeBundleDigest(unsignedPart) === integrity_sha256;
}
