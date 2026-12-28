/**
 * Deterministic pure-TypeScript supervised contrast baselines (Decision Tree & Random Forest
 * with SMOTE minority oversampling) used strictly inside Experiment 3 to contrast
 * Semi-Supervised Novelty Detection against supervised classifiers trained only on Tier 1
 * (Stamp, 2022; Shoeb et al., 2026).
 */

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function squaredDist(a: number[], b: number[]): number {
  let sum = 0;
  for (let i = 0; i < a.length; i++) {
    const d = a[i] - b[i];
    sum += d * d;
  }
  return sum;
}

export function smoteOversample(
  X: number[][],
  y: number[],
  kNeighbors = 5,
  seed = 42,
  targetRatio = 0.5
): { X: number[][]; y: number[] } {
  const minority: number[][] = [];
  let majorityCount = 0;
  for (let i = 0; i < X.length; i++) {
    if (y[i] === 1) minority.push(X[i]);
    else majorityCount++;
  }

  if (minority.length < 2 || majorityCount === 0) {
    return { X: X.map((r) => [...r]), y: [...y] };
  }

  const desiredMinority = Math.min(
    Math.max(minority.length, Math.round(majorityCount * targetRatio)),
    minority.length * 25
  );
  const toGenerate = Math.max(0, desiredMinority - minority.length);
  if (toGenerate === 0) {
    return { X: X.map((r) => [...r]), y: [...y] };
  }

  const k = Math.min(kNeighbors, minority.length - 1);
  const neighbors: number[][] = minority.map((vec, idx) => {
    const dists: Array<{ j: number; d: number }> = [];
    for (let j = 0; j < minority.length; j++) {
      if (j === idx) continue;
      dists.push({ j, d: squaredDist(vec, minority[j]) });
    }
    dists.sort((a, b) => a.d - b.d);
    return dists.slice(0, k).map((item) => item.j);
  });

  const rng = mulberry32(seed);
  const outX = X.map((r) => [...r]);
  const outY = [...y];

  for (let s = 0; s < toGenerate; s++) {
    const baseIdx = Math.floor(rng() * minority.length);
    const nList = neighbors[baseIdx];
    const nbrIdx = nList[Math.floor(rng() * nList.length)];
    const gap = rng();
    const base = minority[baseIdx];
    const nbr = minority[nbrIdx];
    const synth = new Array<number>(base.length);
    for (let f = 0; f < base.length; f++) {
      synth[f] = base[f] + gap * (nbr[f] - base[f]);
    }
    outX.push(synth);
    outY.push(1);
  }

  return { X: outX, y: outY };
}

interface TreeNode {
  isLeaf: boolean;
  probPos: number;
  feature?: number;
  threshold?: number;
  left?: TreeNode;
  right?: TreeNode;
}

function weightedGini(posW: number, negW: number): number {
  const total = posW + negW;
  if (total <= 1e-12) return 0;
  const p = posW / total;
  const n = negW / total;
  return 1 - p * p - n * n;
}

function buildDecisionTree(
  X: number[][],
  y: number[],
  weights: number[],
  indices: number[],
  featureSubset: number[],
  depth: number,
  maxDepth: number,
  minSamplesSplit: number,
  rng: () => number
): TreeNode {
  let posW = 0;
  let negW = 0;
  for (let i = 0; i < indices.length; i++) {
    const idx = indices[i];
    if (y[idx] === 1) posW += weights[idx];
    else negW += weights[idx];
  }
  const totalW = posW + negW;
  const probPos = totalW > 0 ? posW / totalW : 0;

  if (depth >= maxDepth || indices.length < minSamplesSplit || posW <= 1e-9 || negW <= 1e-9) {
    return { isLeaf: true, probPos };
  }

  const parentGini = weightedGini(posW, negW);
  let bestGain = 1e-7;
  let bestFeature = -1;
  let bestThreshold = 0;

  for (let fi = 0; fi < featureSubset.length; fi++) {
    const f = featureSubset[fi];
    const vals = indices.map((idx) => X[idx][f]).sort((a, b) => a - b);
    if (vals[vals.length - 1] - vals[0] <= 1e-12) continue;

    const candidates: number[] = [];
    const steps = Math.min(10, vals.length - 1);
    for (let s = 1; s <= steps; s++) {
      const qIdx = Math.floor((s / (steps + 1)) * vals.length);
      const t = vals[qIdx];
      if (candidates.length === 0 || Math.abs(t - candidates[candidates.length - 1]) > 1e-12) {
        candidates.push(t);
      }
    }

    for (const thresh of candidates) {
      let lPos = 0;
      let lNeg = 0;
      let rPos = 0;
      let rNeg = 0;
      for (let i = 0; i < indices.length; i++) {
        const idx = indices[i];
        const w = weights[idx];
        if (X[idx][f] <= thresh) {
          if (y[idx] === 1) lPos += w;
          else lNeg += w;
        } else {
          if (y[idx] === 1) rPos += w;
          else rNeg += w;
        }
      }
      const lTot = lPos + lNeg;
      const rTot = rPos + rNeg;
      if (lTot <= 1e-9 || rTot <= 1e-9) continue;

      const childGini =
        (lTot / totalW) * weightedGini(lPos, lNeg) + (rTot / totalW) * weightedGini(rPos, rNeg);
      const gain = parentGini - childGini;
      if (gain > bestGain + rng() * 1e-9) {
        bestGain = gain;
        bestFeature = f;
        bestThreshold = thresh;
      }
    }
  }

  if (bestFeature === -1) return { isLeaf: true, probPos };

  const leftIdx: number[] = [];
  const rightIdx: number[] = [];
  for (let i = 0; i < indices.length; i++) {
    const idx = indices[i];
    if (X[idx][bestFeature] <= bestThreshold) leftIdx.push(idx);
    else rightIdx.push(idx);
  }
  if (leftIdx.length === 0 || rightIdx.length === 0) return { isLeaf: true, probPos };

  return {
    isLeaf: false,
    probPos,
    feature: bestFeature,
    threshold: bestThreshold,
    left: buildDecisionTree(
      X,
      y,
      weights,
      leftIdx,
      featureSubset,
      depth + 1,
      maxDepth,
      minSamplesSplit,
      rng
    ),
    right: buildDecisionTree(
      X,
      y,
      weights,
      rightIdx,
      featureSubset,
      depth + 1,
      maxDepth,
      minSamplesSplit,
      rng
    ),
  };
}

function predictTreeProb(node: TreeNode, x: number[]): number {
  if (node.isLeaf || node.feature === undefined || node.threshold === undefined) {
    return node.probPos;
  }
  return x[node.feature] <= node.threshold
    ? predictTreeProb(node.left!, x)
    : predictTreeProb(node.right!, x);
}

function computeBalancedWeights(y: number[]): number[] {
  const pos = y.filter((v) => v === 1).length;
  const neg = y.length - pos;
  const total = y.length || 1;
  const wPos = pos > 0 ? total / (2 * pos) : 1;
  const wNeg = neg > 0 ? total / (2 * neg) : 1;
  return y.map((v) => (v === 1 ? wPos : wNeg));
}

export class SupervisedDecisionTree {
  private root: TreeNode | null = null;
  constructor(private maxDepth = 8, private seed = 42) {}

  public fit(X: number[][], y: number[]): this {
    if (X.length === 0) throw new Error('Empty training data for Decision Tree.');
    const rng = mulberry32(this.seed);
    const weights = computeBalancedWeights(y);
    const indices = X.map((_, i) => i);
    const features = X[0].map((_, f) => f);
    this.root = buildDecisionTree(X, y, weights, indices, features, 0, this.maxDepth, 4, rng);
    return this;
  }

  public predictProba(X: number[][]): number[] {
    if (!this.root) throw new Error('Decision Tree not fitted.');
    return X.map((x) => predictTreeProb(this.root!, x));
  }

  public predict(X: number[][], threshold = 0.5): number[] {
    return this.predictProba(X).map((p) => (p >= threshold ? 1 : 0));
  }
}

export class SupervisedRandomForest {
  private trees: TreeNode[] = [];
  constructor(private nEstimators = 25, private maxDepth = 10, private seed = 42) {}

  public fit(X: number[][], y: number[]): this {
    if (X.length === 0) throw new Error('Empty training data for Random Forest.');
    const rng = mulberry32(this.seed);
    const n = X.length;
    const d = X[0].length;
    const mTry = Math.max(2, Math.floor(Math.sqrt(d)));
    const weights = computeBalancedWeights(y);

    this.trees = [];
    for (let t = 0; t < this.nEstimators; t++) {
      const indices = Array.from({ length: n }, () => Math.floor(rng() * n));
      const pool = Array.from({ length: d }, (_, idx) => idx);
      for (let i = pool.length - 1; i > 0; i--) {
        const j = Math.floor(rng() * (i + 1));
        [pool[i], pool[j]] = [pool[j], pool[i]];
      }
      this.trees.push(
        buildDecisionTree(X, y, weights, indices, pool.slice(0, mTry), 0, this.maxDepth, 4, rng)
      );
    }
    return this;
  }

  public predictProba(X: number[][]): number[] {
    if (this.trees.length === 0) throw new Error('Random Forest not fitted.');
    return X.map((x) => {
      let sum = 0;
      for (let t = 0; t < this.trees.length; t++) sum += predictTreeProb(this.trees[t], x);
      return sum / this.trees.length;
    });
  }

  public predict(X: number[][], threshold = 0.5): number[] {
    return this.predictProba(X).map((p) => (p >= threshold ? 1 : 0));
  }
}
