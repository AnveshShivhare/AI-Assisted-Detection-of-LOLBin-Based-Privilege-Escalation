import type {
  CalibratedThresholds,
  DetectorType,
  EventContextMetadata,
  ExtendedIsolationNode,
  FeatureDeviation,
  IsolationNode,
  OperatingPointKey,
  SanitizedAnomalyPayload,
  SerializedEIFState,
  SerializedIForestState,
} from './types';

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function sampleStandardNormal(rng: () => number): number {
  let u1 = rng();
  if (u1 < 1e-12) u1 = 1e-12;
  const u2 = rng();
  return Math.sqrt(-2.0 * Math.log(u1)) * Math.cos(2.0 * Math.PI * u2);
}

function harmonicC(n: number): number {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  return 2 * (Math.log(n - 1) + 0.5772156649) - (2 * (n - 1)) / n;
}

export function percentile(values: number[], pct: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const rank = (pct / 100) * (sorted.length - 1);
  const low = Math.floor(rank);
  const high = Math.ceil(rank);
  if (low === high) return sorted[low];
  const weight = rank - low;
  return sorted[low] * (1 - weight) + sorted[high] * weight;
}

function computeMeanAndStd(values: number[]): { mean: number; std: number } {
  if (values.length === 0) return { mean: 0, std: 1 };
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  const variance = values.reduce((acc, v) => acc + (v - mean) * (v - mean), 0) / values.length;
  const std = Math.sqrt(variance);
  return { mean, std: std > 1e-12 ? std : 1e-4 };
}

function fitScaler(X: number[][]): { means: number[]; stds: number[] } {
  const n = X.length;
  const d = X[0].length;
  const means = new Array<number>(d).fill(0);
  const stds = new Array<number>(d).fill(1);
  for (let j = 0; j < d; j++) {
    let sum = 0;
    for (let i = 0; i < n; i++) sum += X[i][j];
    const mean = sum / n;
    let varSum = 0;
    for (let i = 0; i < n; i++) {
      const diff = X[i][j] - mean;
      varSum += diff * diff;
    }
    const std = Math.sqrt(varSum / n);
    means[j] = mean;
    stds[j] = std > 1e-12 ? std : 1.0;
  }
  return { means, stds };
}

function applyScaler(X: number[][], means: number[], stds: number[]): number[][] {
  return X.map((row) => row.map((v, j) => (v - means[j]) / stds[j]));
}

function sampleWithoutReplacement(n: number, k: number, rng: () => number): number[] {
  if (k >= n) {
    return Array.from({ length: n }, (_, i) => i);
  }
  const chosen = new Set<number>();
  const out: number[] = [];
  while (out.length < k) {
    const idx = Math.floor(rng() * n);
    if (!chosen.has(idx)) {
      chosen.add(idx);
      out.push(idx);
    }
  }
  return out;
}

/**
 * Calibrates normalized [0, 1] logistic anomaly scores and empirical low-FPR thresholds
 * on held-out benign calibration scores (Stamp 2022 base-rate false-positive control).
 */
function normalizeRawScore(rawDecision: number, anchor: number, std: number): number {
  // Lower rawDecision (0.5 - 2^(-E[h]/c)) means more anomalous.
  const zDist = (anchor - rawDecision) / Math.max(std, 0.01);
  return 1.0 / (1.0 + Math.exp(-1.8 * zDist));
}

function calibrateThresholdsFromBenign(
  rawCalibrationScores: number[]
): CalibratedThresholds {
  const { mean, std } = computeMeanAndStd(rawCalibrationScores);
  // Anchor sits at the 2.5th percentile of benign raw scores (slightly lower than median).
  const anchor = percentile(rawCalibrationScores, 2.5);
  const normScores = rawCalibrationScores.map((s) => normalizeRawScore(s, anchor, std));
  const sortedDesc = [...normScores].sort((a, b) => b - a);
  const n = Math.max(1, sortedDesc.length);

  // Pick threshold just above the k-th highest benign score so empirical FPR <= target
  const pickAtFpr = (targetFpr: number): number => {
    const maxFp = Math.floor(targetFpr * n);
    if (maxFp <= 0) {
      return Number(Math.min(0.9999, sortedDesc[0] + 0.005).toFixed(4));
    }
    const idx = Math.min(sortedDesc.length - 1, maxFp);
    const val = (sortedDesc[Math.max(0, idx - 1)] + sortedDesc[idx]) / 2;
    return Number(Math.min(0.9999, Math.max(0.05, val)).toFixed(4));
  };

  const fpr_1pct = pickAtFpr(0.01);
  const fpr_05pct = Math.max(fpr_1pct, pickAtFpr(0.005));
  const fpr_01pct = Math.max(fpr_05pct, pickAtFpr(0.001));
  const default_050 = 0.5;

  const empiricalFpr = (t: number) =>
    Number((normScores.filter((s) => s >= t).length / n).toFixed(5));

  return {
    fpr_1pct,
    fpr_05pct,
    fpr_01pct,
    default_050,
    observed_fpr: {
      fpr_1pct: empiricalFpr(fpr_1pct),
      fpr_05pct: empiricalFpr(fpr_05pct),
      fpr_01pct: empiricalFpr(fpr_01pct),
      default_050: empiricalFpr(default_050),
    },
    calibration_sample_count: rawCalibrationScores.length,
    raw_score_median: Number(mean.toFixed(6)),
    raw_score_std: Number(std.toFixed(6)),
    raw_decision_anchor: Number(anchor.toFixed(6)),
  };
}

export function getThresholdForOperatingPoint(
  thresholds: CalibratedThresholds,
  op: OperatingPointKey
): number {
  return thresholds[op] ?? thresholds.default_050;
}

function buildFeatureDeviations(
  xVec: number[],
  featureNames: string[],
  benignMeans: number[],
  benignStds: number[],
  topK = 5
): FeatureDeviation[] {
  if (benignMeans.length === 0 || xVec.length === 0) return [];
  const devs: FeatureDeviation[] = featureNames.map((fname, i) => {
    const val = xVec[i] ?? 0;
    const mean = benignMeans[i] ?? 0;
    const std = benignStds[i] ?? 1;
    const z = (val - mean) / std;
    return {
      feature: fname,
      observed_value: Number(val.toFixed(4)),
      baseline_mean: Number(mean.toFixed(4)),
      z_score: Number(z.toFixed(2)),
    };
  });
  devs.sort((a, b) => Math.abs(b.z_score) - Math.abs(a.z_score));
  return devs.slice(0, topK);
}

// =============================================================================
// 1. STANDARD ISOLATION FOREST (Liu, Ting, Zhou — ACM TKDD 2012)
// =============================================================================

function buildIForestTree(
  indices: number[],
  data: number[][],
  nFeatures: number,
  depth: number,
  maxDepth: number,
  rng: () => number
): IsolationNode {
  if (depth >= maxDepth || indices.length <= 1) {
    return { isLeaf: true, size: indices.length };
  }
  for (let attempt = 0; attempt < 8; attempt++) {
    const feat = Math.floor(rng() * nFeatures);
    let minVal = Infinity;
    let maxVal = -Infinity;
    for (let i = 0; i < indices.length; i++) {
      const val = data[indices[i]][feat];
      if (val < minVal) minVal = val;
      if (val > maxVal) maxVal = val;
    }
    if (maxVal > minVal + 1e-12) {
      const splitValue = minVal + rng() * (maxVal - minVal);
      const leftIdx: number[] = [];
      const rightIdx: number[] = [];
      for (let i = 0; i < indices.length; i++) {
        const idx = indices[i];
        if (data[idx][feat] < splitValue) leftIdx.push(idx);
        else rightIdx.push(idx);
      }
      if (leftIdx.length > 0 && rightIdx.length > 0) {
        return {
          isLeaf: false,
          size: indices.length,
          splitFeature: feat,
          splitValue: Number(splitValue.toFixed(6)),
          left: buildIForestTree(leftIdx, data, nFeatures, depth + 1, maxDepth, rng),
          right: buildIForestTree(rightIdx, data, nFeatures, depth + 1, maxDepth, rng),
        };
      }
    }
  }
  return { isLeaf: true, size: indices.length };
}

function iforestPathLength(node: IsolationNode, x: number[], depth = 0): number {
  if (node.isLeaf || node.splitFeature === undefined || node.splitValue === undefined) {
    return depth + harmonicC(node.size);
  }
  return x[node.splitFeature] < node.splitValue
    ? iforestPathLength(node.left!, x, depth + 1)
    : iforestPathLength(node.right!, x, depth + 1);
}

export class IsolationForestDetector {
  public nEstimators: number;
  public randomState: number;
  public featureNames: string[] = [];
  public benignFeatureMeans: number[] = [];
  public benignFeatureStds: number[] = [];
  public thresholds: CalibratedThresholds;
  public isFitted = false;
  public isFrozen = false;
  public fitCallCount = 0;

  private scalerMeans: number[] = [];
  private scalerStds: number[] = [];
  private trees: IsolationNode[] = [];
  private maxSamplesActual = 256;

  constructor(nEstimators = 150, randomState = 42) {
    this.nEstimators = nEstimators;
    this.randomState = randomState;
    this.thresholds = {
      fpr_1pct: 0.55,
      fpr_05pct: 0.62,
      fpr_01pct: 0.72,
      default_050: 0.5,
      observed_fpr: { fpr_1pct: 0, fpr_05pct: 0, fpr_01pct: 0, default_050: 0 },
      calibration_sample_count: 0,
      raw_score_median: 0,
      raw_score_std: 0.05,
      raw_decision_anchor: 0,
    };
  }

  public freeze(): this {
    this.isFrozen = true;
    return this;
  }

  public fit(
    XBenignTrain: number[][],
    featureNames: string[],
    XBenignCalibration?: number[][]
  ): this {
    if (this.isFrozen) {
      throw new Error('Zero-refit violation: cannot call fit() on a frozen IsolationForestDetector.');
    }
    if (XBenignTrain.length === 0) {
      throw new Error('Cannot fit IsolationForestDetector on empty benign training set.');
    }
    this.fitCallCount++;
    this.featureNames = [...featureNames];

    const scaler = fitScaler(XBenignTrain);
    this.scalerMeans = scaler.means;
    this.scalerStds = scaler.stds;
    this.benignFeatureMeans = [...scaler.means];
    this.benignFeatureStds = [...scaler.stds];

    const XScaled = applyScaler(XBenignTrain, this.scalerMeans, this.scalerStds);
    const nSamples = XBenignTrain.length;
    const nFeatures = featureNames.length;
    this.maxSamplesActual = Math.min(256, nSamples);
    const maxDepth = Math.ceil(Math.log2(Math.max(2, this.maxSamplesActual)));
    const rng = mulberry32(this.randomState);

    this.trees = [];
    for (let t = 0; t < this.nEstimators; t++) {
      const sampleIdx = sampleWithoutReplacement(nSamples, this.maxSamplesActual, rng);
      this.trees.push(buildIForestTree(sampleIdx, XScaled, nFeatures, 0, maxDepth, rng));
    }

    const calInput =
      XBenignCalibration && XBenignCalibration.length >= 10
        ? applyScaler(XBenignCalibration, this.scalerMeans, this.scalerStds)
        : XScaled;
    const rawCal = this.rawDecisionScores(calInput);
    this.thresholds = calibrateThresholdsFromBenign(rawCal);
    this.isFitted = true;
    return this;
  }

  private rawDecisionScores(XScaled: number[][]): number[] {
    const cNorm = harmonicC(this.maxSamplesActual) || 1;
    const nTrees = this.trees.length || 1;
    return XScaled.map((x) => {
      let sum = 0;
      for (let t = 0; t < nTrees; t++) sum += iforestPathLength(this.trees[t], x, 0);
      const score = Math.pow(2, -(sum / nTrees) / cNorm);
      return 0.5 - score;
    });
  }

  public score(X: number[][]): { scores: number[]; rawScores: number[] } {
    if (!this.isFitted) throw new Error('IsolationForestDetector must be fitted before scoring.');
    if (X.length === 0) return { scores: [], rawScores: [] };
    const XScaled = applyScaler(X, this.scalerMeans, this.scalerStds);
    const rawScores = this.rawDecisionScores(XScaled);
    const scores = rawScores.map((r) =>
      normalizeRawScore(r, this.thresholds.raw_decision_anchor, this.thresholds.raw_score_std)
    );
    return { scores, rawScores };
  }

  public predict(X: number[][], op: OperatingPointKey = 'default_050'): {
    scores: number[];
    isAnomaly: boolean[];
    thresholdUsed: number;
  } {
    const { scores } = this.score(X);
    const thresholdUsed = getThresholdForOperatingPoint(this.thresholds, op);
    return {
      scores,
      isAnomaly: scores.map((s) => s >= thresholdUsed),
      thresholdUsed,
    };
  }

  public extractFeatureDeviations(xVec: number[], topK = 5): FeatureDeviation[] {
    return buildFeatureDeviations(
      xVec,
      this.featureNames,
      this.benignFeatureMeans,
      this.benignFeatureStds,
      topK
    );
  }

  public serializeState(): SerializedIForestState {
    if (!this.isFitted) throw new Error('Cannot serialize unfitted IsolationForestDetector.');
    return {
      algorithm: 'iforest',
      nEstimators: this.nEstimators,
      randomState: this.randomState,
      maxSamplesActual: this.maxSamplesActual,
      featureNames: [...this.featureNames],
      scalerMeans: [...this.scalerMeans],
      scalerStds: [...this.scalerStds],
      benignFeatureMeans: [...this.benignFeatureMeans],
      benignFeatureStds: [...this.benignFeatureStds],
      trees: this.trees,
      thresholds: this.thresholds,
    };
  }

  public static fromSerializedState(
    state: SerializedIForestState,
    freeze = true
  ): IsolationForestDetector {
    const det = new IsolationForestDetector(state.nEstimators, state.randomState);
    det.maxSamplesActual = state.maxSamplesActual;
    det.featureNames = [...state.featureNames];
    det.scalerMeans = [...state.scalerMeans];
    det.scalerStds = [...state.scalerStds];
    det.benignFeatureMeans = [...state.benignFeatureMeans];
    det.benignFeatureStds = [...state.benignFeatureStds];
    det.trees = state.trees;
    det.thresholds = state.thresholds;
    det.isFitted = true;
    if (freeze) det.freeze();
    return det;
  }
}

// =============================================================================
// 2. EXTENDED ISOLATION FOREST (Hariri et al., IEEE TKDE 2021)
//    Oblique hyperplane splits: (x - p) · n < 0
// =============================================================================

function buildEIFTree(
  indices: number[],
  data: number[][],
  nFeatures: number,
  extensionLevel: number,
  depth: number,
  maxDepth: number,
  rng: () => number
): ExtendedIsolationNode {
  if (depth >= maxDepth || indices.length <= 1) {
    return { isLeaf: true, size: indices.length };
  }

  // Identify features with non-zero spread in this subset
  const activeDims: number[] = [];
  for (let j = 0; j < nFeatures; j++) {
    let minV = Infinity;
    let maxV = -Infinity;
    for (let i = 0; i < indices.length; i++) {
      const v = data[indices[i]][j];
      if (v < minV) minV = v;
      if (v > maxV) maxV = v;
    }
    if (maxV > minV + 1e-12) activeDims.push(j);
  }
  if (activeDims.length === 0) {
    return { isLeaf: true, size: indices.length };
  }

  const effectiveDim = Math.min(activeDims.length, extensionLevel + 1);

  for (let attempt = 0; attempt < 6; attempt++) {
    // Draw random oblique unit-normal slope vector n on effectiveDim active features
    const nVec = new Array<number>(nFeatures).fill(0);
    const dimPool = [...activeDims];
    for (let i = dimPool.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1));
      [dimPool[i], dimPool[j]] = [dimPool[j], dimPool[i]];
    }
    const chosenDims = dimPool.slice(0, effectiveDim);

    let normSq = 0;
    for (const d of chosenDims) {
      const g = sampleStandardNormal(rng);
      nVec[d] = g;
      normSq += g * g;
    }
    const norm = Math.sqrt(normSq);
    if (norm < 1e-12) continue;
    for (const d of chosenDims) nVec[d] /= norm;

    // Project subset points onto nVec and pick intercept point p on [minProj, maxProj]
    let minProj = Infinity;
    let maxProj = -Infinity;
    const projections = new Array<number>(indices.length);
    for (let i = 0; i < indices.length; i++) {
      const row = data[indices[i]];
      let dot = 0;
      for (const d of chosenDims) dot += row[d] * nVec[d];
      projections[i] = dot;
      if (dot < minProj) minProj = dot;
      if (dot > maxProj) maxProj = dot;
    }

    if (maxProj <= minProj + 1e-12) continue;

    const pDot = minProj + rng() * (maxProj - minProj);
    const intercept = new Array<number>(nFeatures).fill(0);
    for (const d of chosenDims) {
      intercept[d] = Number((nVec[d] * pDot).toFixed(5));
    }

    // Store compact rounded normal vector
    const compactN = nVec.map((v) => Number(v.toFixed(5)));

    const leftIdx: number[] = [];
    const rightIdx: number[] = [];
    for (let i = 0; i < indices.length; i++) {
      const row = data[indices[i]];
      let dot = 0;
      for (let d = 0; d < nFeatures; d++) {
        if (compactN[d] !== 0) dot += (row[d] - intercept[d]) * compactN[d];
      }
      if (dot < 0) leftIdx.push(indices[i]);
      else rightIdx.push(indices[i]);
    }

    if (leftIdx.length > 0 && rightIdx.length > 0) {
      return {
        isLeaf: false,
        size: indices.length,
        normalVector: compactN,
        intercept,
        left: buildEIFTree(leftIdx, data, nFeatures, extensionLevel, depth + 1, maxDepth, rng),
        right: buildEIFTree(rightIdx, data, nFeatures, extensionLevel, depth + 1, maxDepth, rng),
      };
    }
  }

  return { isLeaf: true, size: indices.length };
}

function eifPathLength(node: ExtendedIsolationNode, x: number[], depth = 0): number {
  if (node.isLeaf || !node.normalVector || !node.intercept) {
    return depth + harmonicC(node.size);
  }
  const n = node.normalVector;
  const p = node.intercept;
  let dot = 0;
  for (let d = 0; d < n.length; d++) {
    if (n[d] !== 0) dot += (x[d] - p[d]) * n[d];
  }
  return dot < 0
    ? eifPathLength(node.left!, x, depth + 1)
    : eifPathLength(node.right!, x, depth + 1);
}

export class ExtendedIsolationForestDetector {
  public nEstimators: number;
  public randomState: number;
  public extensionLevel: number;
  public featureNames: string[] = [];
  public benignFeatureMeans: number[] = [];
  public benignFeatureStds: number[] = [];
  public thresholds: CalibratedThresholds;
  public isFitted = false;
  public isFrozen = false;
  public fitCallCount = 0;

  private scalerMeans: number[] = [];
  private scalerStds: number[] = [];
  private trees: ExtendedIsolationNode[] = [];
  private maxSamplesActual = 256;

  constructor(nEstimators = 150, randomState = 1042, extensionLevel = 0) {
    this.nEstimators = nEstimators;
    this.randomState = randomState;
    // extensionLevel=0 auto-selects full oblique hyperplane (nFeatures - 1) on fit
    this.extensionLevel = extensionLevel;
    this.thresholds = {
      fpr_1pct: 0.55,
      fpr_05pct: 0.62,
      fpr_01pct: 0.72,
      default_050: 0.5,
      observed_fpr: { fpr_1pct: 0, fpr_05pct: 0, fpr_01pct: 0, default_050: 0 },
      calibration_sample_count: 0,
      raw_score_median: 0,
      raw_score_std: 0.05,
      raw_decision_anchor: 0,
    };
  }

  public freeze(): this {
    this.isFrozen = true;
    return this;
  }

  public fit(
    XBenignTrain: number[][],
    featureNames: string[],
    XBenignCalibration?: number[][]
  ): this {
    if (this.isFrozen) {
      throw new Error(
        'Zero-refit violation: cannot call fit() on a frozen ExtendedIsolationForestDetector.'
      );
    }
    if (XBenignTrain.length === 0) {
      throw new Error('Cannot fit ExtendedIsolationForestDetector on empty benign training set.');
    }
    this.fitCallCount++;
    this.featureNames = [...featureNames];

    const scaler = fitScaler(XBenignTrain);
    this.scalerMeans = scaler.means;
    this.scalerStds = scaler.stds;
    this.benignFeatureMeans = [...scaler.means];
    this.benignFeatureStds = [...scaler.stds];

    const XScaled = applyScaler(XBenignTrain, this.scalerMeans, this.scalerStds);
    const nSamples = XBenignTrain.length;
    const nFeatures = featureNames.length;
    this.maxSamplesActual = Math.min(256, nSamples);
    const maxDepth = Math.ceil(Math.log2(Math.max(2, this.maxSamplesActual)));
    // Use oblique hyperplanes across up to min(nFeatures-1, 8) random dimensions per split
    // (preserves oblique geometry while keeping JSON bundle compact & scoring sub-ms)
    this.extensionLevel =
      this.extensionLevel > 0
        ? Math.min(nFeatures - 1, this.extensionLevel)
        : Math.max(1, Math.min(nFeatures - 1, 8));

    const rng = mulberry32(this.randomState);
    this.trees = [];
    for (let t = 0; t < this.nEstimators; t++) {
      const sampleIdx = sampleWithoutReplacement(nSamples, this.maxSamplesActual, rng);
      this.trees.push(
        buildEIFTree(sampleIdx, XScaled, nFeatures, this.extensionLevel, 0, maxDepth, rng)
      );
    }

    const calInput =
      XBenignCalibration && XBenignCalibration.length >= 10
        ? applyScaler(XBenignCalibration, this.scalerMeans, this.scalerStds)
        : XScaled;
    const rawCal = this.rawDecisionScores(calInput);
    this.thresholds = calibrateThresholdsFromBenign(rawCal);
    this.isFitted = true;
    return this;
  }

  private rawDecisionScores(XScaled: number[][]): number[] {
    const cNorm = harmonicC(this.maxSamplesActual) || 1;
    const nTrees = this.trees.length || 1;
    return XScaled.map((x) => {
      let sum = 0;
      for (let t = 0; t < nTrees; t++) sum += eifPathLength(this.trees[t], x, 0);
      const score = Math.pow(2, -(sum / nTrees) / cNorm);
      return 0.5 - score;
    });
  }

  public score(X: number[][]): { scores: number[]; rawScores: number[] } {
    if (!this.isFitted) {
      throw new Error('ExtendedIsolationForestDetector must be fitted before scoring.');
    }
    if (X.length === 0) return { scores: [], rawScores: [] };
    const XScaled = applyScaler(X, this.scalerMeans, this.scalerStds);
    const rawScores = this.rawDecisionScores(XScaled);
    const scores = rawScores.map((r) =>
      normalizeRawScore(r, this.thresholds.raw_decision_anchor, this.thresholds.raw_score_std)
    );
    return { scores, rawScores };
  }

  public predict(X: number[][], op: OperatingPointKey = 'default_050'): {
    scores: number[];
    isAnomaly: boolean[];
    thresholdUsed: number;
  } {
    const { scores } = this.score(X);
    const thresholdUsed = getThresholdForOperatingPoint(this.thresholds, op);
    return {
      scores,
      isAnomaly: scores.map((s) => s >= thresholdUsed),
      thresholdUsed,
    };
  }

  public extractFeatureDeviations(xVec: number[], topK = 5): FeatureDeviation[] {
    return buildFeatureDeviations(
      xVec,
      this.featureNames,
      this.benignFeatureMeans,
      this.benignFeatureStds,
      topK
    );
  }

  public serializeState(): SerializedEIFState {
    if (!this.isFitted) {
      throw new Error('Cannot serialize unfitted ExtendedIsolationForestDetector.');
    }
    return {
      algorithm: 'eif',
      nEstimators: this.nEstimators,
      randomState: this.randomState,
      maxSamplesActual: this.maxSamplesActual,
      extensionLevel: this.extensionLevel,
      featureNames: [...this.featureNames],
      scalerMeans: [...this.scalerMeans],
      scalerStds: [...this.scalerStds],
      benignFeatureMeans: [...this.benignFeatureMeans],
      benignFeatureStds: [...this.benignFeatureStds],
      trees: this.trees,
      thresholds: this.thresholds,
    };
  }

  public static fromSerializedState(
    state: SerializedEIFState,
    freeze = true
  ): ExtendedIsolationForestDetector {
    const det = new ExtendedIsolationForestDetector(
      state.nEstimators,
      state.randomState,
      state.extensionLevel
    );
    det.maxSamplesActual = state.maxSamplesActual;
    det.featureNames = [...state.featureNames];
    det.scalerMeans = [...state.scalerMeans];
    det.scalerStds = [...state.scalerStds];
    det.benignFeatureMeans = [...state.benignFeatureMeans];
    det.benignFeatureStds = [...state.benignFeatureStds];
    det.trees = state.trees;
    det.thresholds = state.thresholds;
    det.isFitted = true;
    if (freeze) det.freeze();
    return det;
  }
}

/**
 * Builds a strictly sanitized payload for SOC triage (offline rules or Gemini).
 * Strips ALL ground-truth fields (label, tier, technique, mitre_id, source_provenance).
 */
export function buildSanitizedAnomalyPayload(
  xVec: number[],
  metadata: EventContextMetadata,
  detector: DetectorType,
  anomalyScore: number,
  thresholdUsed: number,
  activeModel: IsolationForestDetector | ExtendedIsolationForestDetector
): SanitizedAnomalyPayload {
  return {
    event_id: metadata.event_id,
    timestamp: metadata.timestamp,
    host: metadata.host,
    pid: metadata.pid,
    ppid: metadata.ppid,
    uid: metadata.uid,
    euid: metadata.euid,
    session_id: metadata.session_id,
    binary: metadata.binary,
    parent_binary: metadata.parent_binary,
    command_line: metadata.command_line,
    cwd: metadata.cwd,
    syscall: metadata.syscall,
    detector,
    anomaly_score: Number(anomalyScore.toFixed(4)),
    threshold_used: Number(thresholdUsed.toFixed(4)),
    top_feature_deviations: activeModel.extractFeatureDeviations(xVec, 5),
    sliding_window_commands: [...(metadata.sliding_window_commands || [])],
  };
}
