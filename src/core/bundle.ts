import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { AuditdFeatureExtractor } from './featureExtractor';
import {
  ExtendedIsolationForestDetector,
  IsolationForestDetector,
  percentile,
} from './detectors';
import type {
  AuditdEvent,
  BundleSummary,
  DataProvenance,
  DistributionSummary,
  FrozenBundle,
  WindowScope,
} from './types';

function computeDigest(unsignedBundle: Omit<FrozenBundle, 'integrity_sha256'>): string {
  return crypto.createHash('sha256').update(JSON.stringify(unsignedBundle)).digest('hex');
}

function summarizeScores(scores: number[]): DistributionSummary {
  if (scores.length === 0) {
    return { min: 0, median: 0, p90: 0, p95: 0, p99: 0, max: 0, sample_count: 0 };
  }
  return {
    min: Number(Math.min(...scores).toFixed(4)),
    median: Number(percentile(scores, 50).toFixed(4)),
    p90: Number(percentile(scores, 90).toFixed(4)),
    p95: Number(percentile(scores, 95).toFixed(4)),
    p99: Number(percentile(scores, 99).toFixed(4)),
    max: Number(Math.max(...scores).toFixed(4)),
    sample_count: scores.length,
  };
}

export interface TrainFrozenBundleOptions {
  provenance: DataProvenance;
  trainingSource: string;
  windowSize?: number;
  windowScope?: WindowScope;
  nEstimators?: number;
  randomState?: number;
  description?: string;
}

export interface LoadedFrozenBundle {
  bundle: FrozenBundle;
  extractor: AuditdFeatureExtractor;
  iforest: IsolationForestDetector;
  eif: ExtendedIsolationForestDetector;
}

/**
 * Fits the entire Semi-Supervised Novelty Detection pipeline (feature extractor + 150-tree
 * Isolation Forest + 150-tree Extended Isolation Forest) strictly on the chronological 70%
 * benign-only split, calibrates empirical low-FPR thresholds on the held-out 30% benign
 * split, freezes all components, and signs the bundle with a SHA-256 digest.
 */
export function trainAndFreezeDualBundle(
  chronologicalBenignEvents: AuditdEvent[],
  options: TrainFrozenBundleOptions
): LoadedFrozenBundle {
  if (chronologicalBenignEvents.length < 10) {
    throw new Error('Need at least 10 benign events to train and calibrate frozen dual bundle.');
  }

  const splitIdx = Math.max(5, Math.floor(chronologicalBenignEvents.length * 0.7));
  const trainEvents = chronologicalBenignEvents.slice(0, splitIdx);
  const holdoutEvents = chronologicalBenignEvents.slice(splitIdx);
  const calibrationEvents = holdoutEvents.length >= 10 ? holdoutEvents : trainEvents;

  const windowSize = options.windowSize ?? 3;
  const windowScope = options.windowScope ?? 'session';
  const nEstimators = options.nEstimators ?? 150;
  const randomState = options.randomState ?? 42;

  const extractor = new AuditdFeatureExtractor({ windowSize, windowScope });
  extractor.fit(trainEvents);

  const { X: XTrain, featureNames } = extractor.transform(trainEvents, windowSize, windowScope);
  const { X: XCal } = extractor.transform(calibrationEvents, windowSize, windowScope);

  const iforest = new IsolationForestDetector(nEstimators, randomState);
  iforest.fit(XTrain, featureNames, XCal);

  const eif = new ExtendedIsolationForestDetector(nEstimators, randomState + 1000);
  eif.fit(XTrain, featureNames, XCal);

  const ifHoldoutScores = iforest.score(XCal).scores;
  const eifHoldoutScores = eif.score(XCal).scores;

  const unsignedBundle: Omit<FrozenBundle, 'integrity_sha256'> = {
    schema_version: '2.0.0',
    paradigm: 'Semi-Supervised Novelty Detection',
    provenance: options.provenance,
    trained_at: new Date().toISOString(),
    training_source: options.trainingSource,
    training_event_count: trainEvents.length,
    holdout_calibration_count: calibrationEvents.length,
    split_strategy: 'chronological_70_30_benign_only',
    description:
      options.description ||
      `Frozen Semi-Supervised Novelty Detection bundle (${options.provenance}, N=${windowSize}, ${windowScope} scope, ${nEstimators}-tree iForest + ${nEstimators}-tree EIF).`,
    extractor_state: extractor.serializeState(),
    iforest_state: iforest.serializeState(),
    eif_state: eif.serializeState(),
    benign_holdout_distribution: {
      iforest: summarizeScores(ifHoldoutScores),
      eif: summarizeScores(eifHoldoutScores),
    },
  };

  const integrity_sha256 = computeDigest(unsignedBundle);
  const bundle: FrozenBundle = { ...unsignedBundle, integrity_sha256 };

  extractor.freeze();
  iforest.freeze();
  eif.freeze();

  return { bundle, extractor, iforest, eif };
}

export function saveFrozenBundle(bundle: FrozenBundle, filePath: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(bundle), 'utf-8');
}

export function loadFrozenBundle(filePath: string): LoadedFrozenBundle {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Frozen bundle not found: ${filePath}`);
  }
  const raw = JSON.parse(fs.readFileSync(filePath, 'utf-8')) as FrozenBundle;
  if (
    !raw ||
    raw.schema_version !== '2.0.0' ||
    !raw.integrity_sha256 ||
    !raw.iforest_state ||
    !raw.eif_state
  ) {
    throw new Error(`Invalid or legacy bundle format (expected v2.0.0 dual bundle): ${filePath}`);
  }

  const { integrity_sha256, ...unsignedPart } = raw;
  const expected = computeDigest(unsignedPart);
  if (expected !== integrity_sha256) {
    throw new Error(
      `SHA-256 integrity mismatch for ${path.basename(filePath)}: expected ${expected.slice(0, 12)}, got ${integrity_sha256.slice(0, 12)}`
    );
  }

  const extractor = AuditdFeatureExtractor.fromSerializedState(raw.extractor_state, true);
  const iforest = IsolationForestDetector.fromSerializedState(raw.iforest_state, true);
  const eif = ExtendedIsolationForestDetector.fromSerializedState(raw.eif_state, true);

  return { bundle: raw, extractor, iforest, eif };
}

export function toBundleSummary(name: string, loaded: LoadedFrozenBundle): BundleSummary {
  const { bundle, extractor, iforest, eif } = loaded;
  return {
    name,
    provenance: bundle.provenance,
    trained_at: bundle.trained_at,
    training_source: bundle.training_source,
    training_event_count: bundle.training_event_count,
    holdout_calibration_count: bundle.holdout_calibration_count,
    feature_count: bundle.extractor_state.featureNames.length,
    feature_names: [...bundle.extractor_state.featureNames],
    window_size: bundle.extractor_state.windowSize,
    window_scope: bundle.extractor_state.windowScope,
    iforest_trees: bundle.iforest_state.nEstimators,
    eif_trees: bundle.eif_state.nEstimators,
    iforest_thresholds: bundle.iforest_state.thresholds,
    eif_thresholds: bundle.eif_state.thresholds,
    sha256: bundle.integrity_sha256,
    zero_refit_enforced: extractor.isFrozen && iforest.isFrozen && eif.isFrozen,
    nlp_method: bundle.extractor_state.nlpMethod,
    paradigm: bundle.paradigm,
  };
}
