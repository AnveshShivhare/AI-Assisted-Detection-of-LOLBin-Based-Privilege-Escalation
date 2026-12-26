import type {
  AnomalyPayload,
  EventMetadata,
  FeatureDeviation,
  IsolationNode,
  SerializedDetectorState,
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

function computeStd(values: number[]): number {
  if (values.length === 0) return 0;
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  const variance = values.reduce((acc, v) => acc + (v - mean) * (v - mean), 0) / values.length;
  return Math.sqrt(variance);
}

function buildIsolationTree(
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

  // Try up to 8 random feature draws to find a non-constant feature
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
        if (data[idx][feat] < splitValue) {
          leftIdx.push(idx);
        } else {
          rightIdx.push(idx);
        }
      }
      if (leftIdx.length > 0 && rightIdx.length > 0) {
        return {
          isLeaf: false,
          size: indices.length,
          splitFeature: feat,
          splitValue,
          left: buildIsolationTree(leftIdx, data, nFeatures, depth + 1, maxDepth, rng),
          right: buildIsolationTree(rightIdx, data, nFeatures, depth + 1, maxDepth, rng),
        };
      }
    }
  }

  return { isLeaf: true, size: indices.length };
}

function pathLength(node: IsolationNode, x: number[], currentDepth = 0): number {
  if (node.isLeaf || node.splitFeature === undefined || node.splitValue === undefined) {
    return currentDepth + harmonicC(node.size);
  }
  if (x[node.splitFeature] < node.splitValue) {
    return pathLength(node.left!, x, currentDepth + 1);
  }
  return pathLength(node.right!, x, currentDepth + 1);
}

/**
 * Unsupervised Isolation Forest anomaly detector with StandardScaler and OS-stratified calibration.
 * Supports frozen serialization/deserialization to strictly enforce zero-refit inference.
 * Grounding: Liu, Ting, Zhou (IEEE ICDM 2008) & SLR (2026).
 */
export class AnomalyDetector {
  public contamination: number;
  public nEstimators: number;
  public randomState: number;
  public featureNames: string[] = [];
  public benignFeatureMeans: number[] = [];
  public benignFeatureStds: number[] = [];
  public osThresholds: Record<string, number> = {};
  public osScoreStds: Record<string, number> = {};
  public globalThreshold = 0;
  public isFitted = false;
  public isFrozen = false;
  public fitCallCount = 0;

  private scalerMeans: number[] = [];
  private scalerStds: number[] = [];
  private trees: IsolationNode[] = [];
  private maxSamplesActual = 256;

  constructor(contamination = 0.025, nEstimators = 150, randomState = 42) {
    this.contamination = contamination;
    this.nEstimators = nEstimators;
    this.randomState = randomState;
  }

  public freeze(): this {
    this.isFrozen = true;
    return this;
  }

  public serializeState(): SerializedDetectorState {
    if (!this.isFitted) {
      throw new Error('Cannot serialize unfitted AnomalyDetector.');
    }
    return {
      contamination: this.contamination,
      nEstimators: this.nEstimators,
      randomState: this.randomState,
      featureNames: [...this.featureNames],
      benignFeatureMeans: [...this.benignFeatureMeans],
      benignFeatureStds: [...this.benignFeatureStds],
      osThresholds: { ...this.osThresholds },
      osScoreStds: { ...this.osScoreStds },
      globalThreshold: this.globalThreshold,
      scalerMeans: [...this.scalerMeans],
      scalerStds: [...this.scalerStds],
      trees: this.trees,
      maxSamplesActual: this.maxSamplesActual,
    };
  }

  public static fromSerializedState(
    state: SerializedDetectorState,
    freeze = true
  ): AnomalyDetector {
    const det = new AnomalyDetector(state.contamination, state.nEstimators, state.randomState);
    det.featureNames = [...(state.featureNames || [])];
    det.benignFeatureMeans = [...(state.benignFeatureMeans || [])];
    det.benignFeatureStds = [...(state.benignFeatureStds || [])];
    det.osThresholds = { ...(state.osThresholds || {}) };
    det.osScoreStds = { ...(state.osScoreStds || {}) };
    det.globalThreshold = state.globalThreshold;
    det.scalerMeans = [...(state.scalerMeans || [])];
    det.scalerStds = [...(state.scalerStds || [])];
    det.trees = state.trees || [];
    det.maxSamplesActual = state.maxSamplesActual || 256;
    det.isFitted = true;
    if (freeze) det.freeze();
    return det;
  }

  private scaleMatrix(X: number[][]): number[][] {
    return X.map((row) =>
      row.map((val, j) => (val - this.scalerMeans[j]) / this.scalerStds[j])
    );
  }

  private decisionFunction(XScaled: number[][]): number[] {
    const cNorm = harmonicC(this.maxSamplesActual) || 1;
    const nTrees = this.trees.length || 1;

    return XScaled.map((x) => {
      let sumDepth = 0;
      for (let t = 0; t < nTrees; t++) {
        sumDepth += pathLength(this.trees[t], x, 0);
      }
      const avgDepth = sumDepth / nTrees;
      const score = Math.pow(2, -avgDepth / cNorm);
      // Lower (more negative) = more anomalous
      return 0.5 - score;
    });
  }

  public fitUnsupervised(XBenign: number[][], featureNames: string[]): this {
    if (this.isFrozen) {
      throw new Error(
        'Zero-refit violation: cannot call fitUnsupervised() on a frozen AnomalyDetector.'
      );
    }
    if (XBenign.length === 0) {
      throw new Error('Cannot fit AnomalyDetector on empty benign dataset.');
    }

    this.fitCallCount++;
    this.featureNames = [...featureNames];
    const nSamples = XBenign.length;
    const nFeatures = featureNames.length;

    // Fit StandardScaler and store benign moments
    this.scalerMeans = new Array(nFeatures).fill(0);
    this.scalerStds = new Array(nFeatures).fill(1);
    this.benignFeatureMeans = new Array(nFeatures).fill(0);
    this.benignFeatureStds = new Array(nFeatures).fill(1);

    for (let j = 0; j < nFeatures; j++) {
      let sum = 0;
      for (let i = 0; i < nSamples; i++) sum += XBenign[i][j];
      const mean = sum / nSamples;
      let varSum = 0;
      for (let i = 0; i < nSamples; i++) {
        const d = XBenign[i][j] - mean;
        varSum += d * d;
      }
      const std = Math.sqrt(varSum / nSamples);
      this.scalerMeans[j] = mean;
      this.scalerStds[j] = std > 1e-12 ? std : 1.0;
      this.benignFeatureMeans[j] = mean;
      this.benignFeatureStds[j] = std > 1e-12 ? std : 1.0;
    }

    const XScaled = this.scaleMatrix(XBenign);
    this.maxSamplesActual = Math.min(256, nSamples);
    const maxDepth = Math.ceil(Math.log2(Math.max(2, this.maxSamplesActual)));
    const rng = mulberry32(this.randomState);

    this.trees = [];
    for (let t = 0; t < this.nEstimators; t++) {
      const sampleIndices: number[] = [];
      const chosen = new Set<number>();
      if (this.maxSamplesActual >= nSamples) {
        for (let i = 0; i < nSamples; i++) sampleIndices.push(i);
      } else {
        while (sampleIndices.length < this.maxSamplesActual) {
          const idx = Math.floor(rng() * nSamples);
          if (!chosen.has(idx)) {
            chosen.add(idx);
            sampleIndices.push(idx);
          }
        }
      }
      this.trees.push(
        buildIsolationTree(sampleIndices, XScaled, nFeatures, 0, maxDepth, rng)
      );
    }

    // Calibrate OS-stratified decision thresholds on benign baseline
    const rawBenign = this.decisionFunction(XScaled);
    this.globalThreshold = percentile(rawBenign, this.contamination * 100);
    this.osThresholds = {};
    this.osScoreStds = {};

    const isWinIdx = this.featureNames.indexOf('is_windows');
    if (isWinIdx !== -1) {
      const linScores: number[] = [];
      const winScores: number[] = [];
      for (let i = 0; i < nSamples; i++) {
        if (XBenign[i][isWinIdx] > 0.5) {
          winScores.push(rawBenign[i]);
        } else {
          linScores.push(rawBenign[i]);
        }
      }
      if (linScores.length > 0) {
        this.osThresholds.linux = percentile(
          linScores,
          Math.min(this.contamination * 1.35 * 100, 3.5)
        );
        this.osScoreStds.linux = computeStd(linScores) || 0.05;
      }
      if (winScores.length > 0) {
        this.osThresholds.windows = percentile(winScores, this.contamination * 100);
        this.osScoreStds.windows = computeStd(winScores) || 0.05;
      }
    }

    this.isFitted = true;
    return this;
  }

  public predictAnomaly(X: number[][]): { isAnomaly: boolean[]; scores: number[] } {
    if (!this.isFitted) {
      throw new Error('Detector must be fitted on benign baseline first.');
    }
    if (X.length === 0) return { isAnomaly: [], scores: [] };

    const XScaled = this.scaleMatrix(X);
    const rawScores = this.decisionFunction(XScaled);

    const isAnomaly = new Array<boolean>(X.length).fill(false);
    const normScores = new Array<number>(X.length).fill(0);

    const isWinIdx = this.featureNames.indexOf('is_windows');
    const hasOsCal = isWinIdx !== -1 && Object.keys(this.osThresholds).length > 0;
    const globalStd = computeStd(rawScores) || 0.05;

    for (let i = 0; i < X.length; i++) {
      let thresh = this.globalThreshold;
      let stdS = globalStd;
      if (hasOsCal) {
        const osName = X[i][isWinIdx] > 0.5 ? 'windows' : 'linux';
        thresh = this.osThresholds[osName] ?? this.globalThreshold;
        stdS = this.osScoreStds[osName] ?? 0.05;
      }
      isAnomaly[i] = rawScores[i] < thresh;
      const zDist = (thresh - rawScores[i]) / Math.max(stdS, 0.01);
      normScores[i] = 1.0 / (1.0 + Math.exp(-1.8 * zDist));
    }

    return { isAnomaly, scores: normScores };
  }

  public extractFeatureDeviations(xVec: number[], topK = 5): FeatureDeviation[] {
    if (this.benignFeatureMeans.length === 0 || xVec.length === 0) return [];

    const deviations: FeatureDeviation[] = this.featureNames.map((fname, i) => {
      const val = xVec[i] ?? 0;
      const mean = this.benignFeatureMeans[i] ?? 0;
      const std = this.benignFeatureStds[i] ?? 1;
      const z = (val - mean) / std;
      return {
        feature: fname,
        observed_value: Number(val.toFixed(4)),
        baseline_mean: Number(mean.toFixed(4)),
        z_score: Number(z.toFixed(2)),
      };
    });

    deviations.sort((a, b) => Math.abs(b.z_score) - Math.abs(a.z_score));
    return deviations.slice(0, topK);
  }

  /**
   * Builds a strictly sanitized payload for SOC attribution, stripping all ground-truth
   * fields (label, tier, technique, mitre_technique_id, source_provenance).
   */
  public buildAnomalyPayload(
    xVec: number[],
    metadata: EventMetadata,
    anomalyScore: number
  ): AnomalyPayload {
    return {
      event_id: metadata.event_id,
      timestamp: metadata.timestamp,
      os_type: metadata.os_type,
      process_name: metadata.process_name,
      parent_process_name: metadata.parent_process_name,
      command_line: metadata.command_line,
      session_id: metadata.session_id,
      anomaly_score: Number(anomalyScore.toFixed(4)),
      flagged_by_engine: 'IsolationForest_v1.0',
      top_feature_deviations: this.extractFeatureDeviations(xVec, 5),
      sliding_window_commands: metadata.sliding_window_commands || [],
    };
  }
}
