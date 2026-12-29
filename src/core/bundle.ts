import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { calibrate, percentile } from './calibration';
import {
  CommandBaseline,
  EXEC_CUE_FEATURES,
  featureNames,
  WindowTracker,
  type BaselineState,
  type FeatureName,
} from './features';
import {
  compileForest,
  fitForest,
  type ExtendedIsolationForestState,
  type ForestOptions,
  type IsolationForestState,
  type Scorer,
} from './forest';
import {
  PROVENANCE,
  type AuditEvent,
  type DetectorId,
  type FeatureDeviation,
  type Provenance,
  type ScoredEvent,
  type ThresholdTable,
  type WindowScope,
} from './types';

/** Written by `cli:train` and read by everything else. */
export const BUNDLE_FILE = 'models/real_auditd_bundle.json';

export const DETECTORS: readonly DetectorId[] = ['iforest', 'eif'];
/** First 70% of the benign log. The other 30% is never read during training. */
export const TRAIN_FRACTION = 0.7;
/** Last 1/7 of that 70% (10% of the log) sets thresholds and is not used to fit the model. */
const CALIBRATION_SHARE = 1 / 7;
const BUNDLE_SCHEMA = 'lolbin_frozen_bundle_v3';

export interface VariantSpec {
  id: string;
  label: string;
  window: number;
  scope: WindowScope;
  dropped: FeatureName[];
}

export const PRIMARY_VARIANT = 'session_n3';
export const VARIANTS: readonly VariantSpec[] = [
  { id: 'session_n1', label: 'Isolated command (N=1)', window: 1, scope: 'session', dropped: [] },
  { id: 'session_n3', label: 'Session window N=3', window: 3, scope: 'session', dropped: [] },
  { id: 'session_n4', label: 'Session window N=4', window: 4, scope: 'session', dropped: [] },
  { id: 'session_n5', label: 'Session window N=5', window: 5, scope: 'session', dropped: [] },
  { id: 'host_n3', label: 'Host-wide flat window N=3', window: 3, scope: 'host', dropped: [] },
  {
    id: 'session_n3_no_cues',
    label: 'Session window N=3, structural cues removed',
    window: 3,
    scope: 'session',
    dropped: [...EXEC_CUE_FEATURES],
  },
];

export interface ScoreSummary {
  count: number;
  median: number;
  p95: number;
  p99: number;
  max: number;
}

export interface VariantModel {
  spec: VariantSpec;
  features: FeatureName[];
  scaler: { mean: number[]; std: number[] };
  /** Features that never varied in benign training. iForest cannot split on these. */
  constant_features: FeatureName[];
  iforest: IsolationForestState;
  eif: ExtendedIsolationForestState;
  thresholds: Record<DetectorId, ThresholdTable>;
  calibration_scores: Record<DetectorId, ScoreSummary>;
}

export interface FrozenBundle {
  schema: typeof BUNDLE_SCHEMA;
  paradigm: 'Semi-Supervised Novelty Detection';
  provenance: Provenance;
  /** Not covered by the digest, so retraining on the same log reproduces the same digest. */
  created_at: string;
  training: {
    source_file: string;
    source_sha256: string;
    benign_events: number;
    fit_events: number;
    calibration_events: number;
    train_fraction: number;
    /** First event the model has never seen. `cli:evaluate` starts its hold-out here. */
    holdout_starts_at: string;
  };
  baseline: BaselineState;
  models: Record<string, VariantModel>;
  sha256: string;
}

export interface TrainingInput {
  events: readonly AuditEvent[];
  sourceFile: string;
  sourceSha256: string;
  variants?: readonly string[];
  forest?: ForestOptions;
}

export function summarizeScores(scores: readonly number[]): ScoreSummary {
  return {
    count: scores.length,
    median: percentile(scores, 50),
    p95: percentile(scores, 95),
    p99: percentile(scores, 99),
    max: scores.reduce((a, b) => Math.max(a, b), 0),
  };
}

function digest(bundle: Omit<FrozenBundle, 'sha256'>): string {
  const covered: Partial<typeof bundle> = { ...bundle };
  delete covered.created_at;
  return crypto.createHash('sha256').update(JSON.stringify(covered)).digest('hex');
}

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    Object.values(value).forEach(deepFreeze);
  }
  return value;
}

export function splitBenign<T>(events: readonly T[]): { fit: T[]; calibration: T[]; holdout: T[] } {
  const trainEnd = Math.floor(events.length * TRAIN_FRACTION);
  const fitEnd = trainEnd - Math.floor(trainEnd * CALIBRATION_SHARE);
  return {
    fit: events.slice(0, fitEnd),
    calibration: events.slice(fitEnd, trainEnd),
    holdout: events.slice(trainEnd),
  };
}

function standardize(values: Record<FeatureName, number>, model: VariantModel): number[] {
  return model.features.map((name, i) => (values[name] - model.scaler.mean[i]) / model.scaler.std[i]);
}

function trainVariant(
  spec: VariantSpec,
  baseline: CommandBaseline,
  fitEvents: readonly AuditEvent[],
  calibrationEvents: readonly AuditEvent[],
  forest: ForestOptions
): VariantModel {
  const features = featureNames(spec.window, spec.dropped);
  const tracker = new WindowTracker(baseline, spec.window, spec.scope);
  const rows = fitEvents.map((e) => tracker.push(e).values);
  const mean = features.map((f) => rows.reduce((sum, r) => sum + r[f], 0) / rows.length);
  const spread = features.map((f, i) =>
    Math.sqrt(rows.reduce((sum, r) => sum + (r[f] - mean[i]) ** 2, 0) / rows.length)
  );
  const model = {
    spec,
    features,
    scaler: { mean, std: spread.map((s) => (s > 1e-9 ? s : 1)) },
    constant_features: features.filter((_, i) => spread[i] <= 1e-9),
  } as VariantModel;
  const X = rows.map((r) => standardize(r, model));
  model.iforest = fitForest('iforest', X, forest) as IsolationForestState;
  model.eif = fitForest('eif', X, {
    ...forest,
    seed: (forest.seed ?? 42) + 1000,
  }) as ExtendedIsolationForestState;
  // The window carries over from the fit slice, exactly as it would on a running host.
  const calibrationRows = calibrationEvents.map((e) => standardize(tracker.push(e).values, model));
  const scores = {
    iforest: calibrationRows.map(compileForest(model.iforest)),
    eif: calibrationRows.map(compileForest(model.eif)),
  };
  model.thresholds = { iforest: calibrate(scores.iforest), eif: calibrate(scores.eif) };
  model.calibration_scores = {
    iforest: summarizeScores(scores.iforest),
    eif: summarizeScores(scores.eif),
  };
  return model;
}

/** The only function in the project that fits the novelty detectors. Reads the first 70% only. */
export function trainBundle(input: TrainingInput): FrozenBundle {
  const { fit, calibration, holdout } = splitBenign(input.events);
  if (fit.length < 50 || calibration.length < 5 || holdout.length < 1) {
    throw new Error(
      `Not enough benign events to train (${input.events.length}). Capture at least 100 execve events.`
    );
  }
  const baseline = CommandBaseline.fit(fit);
  const wanted = input.variants ?? VARIANTS.map((v) => v.id);
  const models: Record<string, VariantModel> = {};
  for (const spec of VARIANTS.filter((v) => wanted.includes(v.id))) {
    models[spec.id] = trainVariant(spec, baseline, fit, calibration, input.forest ?? {});
  }
  const bundle: Omit<FrozenBundle, 'sha256'> = {
    schema: BUNDLE_SCHEMA,
    paradigm: 'Semi-Supervised Novelty Detection',
    provenance: PROVENANCE,
    created_at: new Date().toISOString(),
    training: {
      source_file: input.sourceFile,
      source_sha256: input.sourceSha256,
      benign_events: input.events.length,
      fit_events: fit.length,
      calibration_events: calibration.length,
      train_fraction: TRAIN_FRACTION,
      holdout_starts_at: holdout[0].event_id,
    },
    baseline: baseline.state,
    models,
  };
  return { ...bundle, sha256: digest(bundle) };
}

export function saveBundle(bundle: FrozenBundle, file: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(bundle));
}

/**
 * A loaded, integrity-checked model. It can only score. There is no fit method, the state is
 * deep-frozen, and `fit()` exists solely to fail loudly if someone tries.
 */
export class FrozenDetector {
  private readonly baseline: CommandBaseline;
  private readonly compiled = new Map<string, Record<DetectorId, Scorer>>();

  constructor(
    readonly bundle: FrozenBundle,
    readonly name: string
  ) {
    if (bundle.schema !== BUNDLE_SCHEMA) {
      throw new Error(`${name} is not a ${BUNDLE_SCHEMA} bundle. Re-run npm run cli:train.`);
    }
    if (bundle.provenance !== PROVENANCE) {
      throw new Error(`${name} was not trained on ${PROVENANCE} telemetry.`);
    }
    this.verifyIntegrity();
    deepFreeze(bundle);
    this.baseline = CommandBaseline.load(bundle.baseline);
  }

  static load(file: string): FrozenDetector {
    if (!fs.existsSync(file)) {
      throw new Error(`No frozen bundle at ${file}. Run npm run cli:train first.`);
    }
    return new FrozenDetector(JSON.parse(fs.readFileSync(file, 'utf8')), path.basename(file));
  }

  /** Recomputes the SHA-256 over everything that affects a score. */
  verifyIntegrity(): void {
    const { sha256, ...rest } = this.bundle;
    if (digest(rest) !== sha256) {
      throw new Error(`${this.name} failed its SHA-256 integrity check. Retrain or restore it.`);
    }
  }

  fit(): never {
    throw new Error('Zero-refit violation: a frozen bundle can only score. Use npm run cli:train.');
  }

  model(variant: string = PRIMARY_VARIANT): VariantModel {
    const model = this.bundle.models[variant];
    if (!model) throw new Error(`${this.name} has no model variant "${variant}".`);
    return model;
  }

  /** A scorer with its own window memory. Use one per host stream, or one per log file. */
  scorer(variant: string = PRIMARY_VARIANT): (event: AuditEvent) => ScoredEvent {
    const model = this.model(variant);
    const tracker = new WindowTracker(this.baseline, model.spec.window, model.spec.scope);
    let forests = this.compiled.get(variant);
    if (!forests) {
      forests = { iforest: compileForest(model.iforest), eif: compileForest(model.eif) };
      this.compiled.set(variant, forests);
    }
    const { iforest, eif } = forests;
    return (event) => {
      const { values, window, window_commands, exec_cues } = tracker.push(event);
      const vector = standardize(values, model);
      return {
        event,
        vector,
        window,
        window_commands,
        exec_cues,
        scores: { iforest: iforest(vector), eif: eif(vector) },
      };
    };
  }

  /** The score a command gets as the first in its session, with no window behind it. */
  scoreAlone(event: AuditEvent, variant: string = PRIMARY_VARIANT): Record<DetectorId, number> {
    return this.scorer(variant)(event).scores;
  }

  /** Largest standardised deviations from the benign mean: the "why" shown to an analyst. */
  explain(scored: ScoredEvent, top = 5, variant: string = PRIMARY_VARIANT): FeatureDeviation[] {
    const { features, scaler, constant_features } = this.model(variant);
    return features
      .map((feature, i) => ({
        feature,
        value: Number((scored.vector[i] * scaler.std[i] + scaler.mean[i]).toFixed(4)),
        benign_mean: Number(scaler.mean[i].toFixed(4)),
        z_score: Number(scored.vector[i].toFixed(2)),
        constant_in_training: constant_features.includes(feature),
      }))
      .sort((a, b) => Math.abs(b.z_score) - Math.abs(a.z_score))
      .slice(0, top);
  }
}
