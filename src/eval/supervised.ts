import { createRng, sampleIndices, type Rng } from '../core/rng';

/**
 * Supervised contrast baselines for Experiment 3 only. They are trained inside `cli:evaluate` on
 * benign training rows plus Tier 1 attacks, never saved, and never used by the live detector.
 */

interface Leaf {
  probability: number;
}
interface Split {
  feature: number;
  cut: number;
  low: TreeNode;
  high: TreeNode;
}
type TreeNode = Leaf | Split;

const MAX_DEPTH = 12;
const MIN_LEAF = 2;
const CANDIDATE_CUTS = 24;

function gini(positive: number, total: number): number {
  const p = positive / total;
  return 2 * p * (1 - p);
}

function growTree(
  X: number[][],
  y: number[],
  rows: number[],
  featuresPerSplit: number,
  rng: Rng,
  depth = 0
): TreeNode {
  const positives = rows.reduce((sum, r) => sum + y[r], 0);
  const leaf = { probability: positives / rows.length };
  if (depth >= MAX_DEPTH || rows.length < 2 * MIN_LEAF) return leaf;
  if (positives === 0 || positives === rows.length) return leaf;

  let best: { feature: number; cut: number; impurity: number } | null = null;
  const parent = gini(positives, rows.length);
  for (const feature of sampleIndices(X[0].length, featuresPerSplit, rng)) {
    const distinct = [...new Set(rows.map((r) => X[r][feature]))].sort((a, b) => a - b);
    const stride = Math.max(1, Math.floor(distinct.length / CANDIDATE_CUTS));
    for (let i = stride; i < distinct.length; i += stride) {
      const cut = (distinct[i - 1] + distinct[i]) / 2;
      let low = 0;
      let lowPositive = 0;
      for (const r of rows) {
        if (X[r][feature] < cut) {
          low++;
          lowPositive += y[r];
        }
      }
      const high = rows.length - low;
      if (low < MIN_LEAF || high < MIN_LEAF) continue;
      const impurity =
        (low * gini(lowPositive, low) + high * gini(positives - lowPositive, high)) / rows.length;
      if (impurity < parent - 1e-9 && (!best || impurity < best.impurity)) {
        best = { feature, cut, impurity };
      }
    }
  }
  if (!best) return leaf;
  const { feature, cut } = best;
  const child = (subset: number[]) => growTree(X, y, subset, featuresPerSplit, rng, depth + 1);
  return {
    feature,
    cut,
    low: child(rows.filter((r) => X[r][feature] < cut)),
    high: child(rows.filter((r) => X[r][feature] >= cut)),
  };
}

function predict(node: TreeNode, x: readonly number[]): number {
  while ('feature' in node) node = x[node.feature] < node.cut ? node.low : node.high;
  return node.probability;
}

export type Classifier = (x: readonly number[]) => number;

export function trainDecisionTree(X: number[][], y: number[], seed = 42): Classifier {
  const root = growTree(X, y, X.map((_, i) => i), X[0].length, createRng(seed));
  return (x) => predict(root, x);
}

export function trainRandomForest(X: number[][], y: number[], trees = 50, seed = 42): Classifier {
  const rng = createRng(seed);
  const featuresPerSplit = Math.ceil(Math.sqrt(X[0].length));
  const roots = Array.from({ length: trees }, () => {
    const bootstrap = X.map(() => Math.floor(rng() * X.length));
    return growTree(X, y, bootstrap, featuresPerSplit, rng);
  });
  return (x) => roots.reduce((sum, root) => sum + predict(root, x), 0) / trees;
}

/** SMOTE: adds synthetic positives between real ones until positives are `ratio` of negatives. */
export function smote(
  X: number[][],
  y: number[],
  ratio = 0.5,
  neighbours = 5,
  seed = 42
): { X: number[][]; y: number[] } {
  const minority = X.filter((_, i) => y[i] === 1);
  const wanted = Math.floor((X.length - minority.length) * ratio) - minority.length;
  if (minority.length < 2 || wanted <= 0) return { X, y };
  const rng = createRng(seed);
  const distance = (a: number[], b: number[]) => a.reduce((sum, v, i) => sum + (v - b[i]) ** 2, 0);
  const nearest = minority.map((row, i) =>
    minority
      .map((other, j) => ({ j, d: distance(row, other) }))
      .filter(({ j }) => j !== i)
      .sort((a, b) => a.d - b.d)
      .slice(0, neighbours)
      .map(({ j }) => j)
  );
  const synthetic = Array.from({ length: wanted }, () => {
    const i = Math.floor(rng() * minority.length);
    const j = nearest[i][Math.floor(rng() * nearest[i].length)];
    const t = rng();
    return minority[i].map((v, f) => v + t * (minority[j][f] - v));
  });
  return { X: [...X, ...synthetic], y: [...y, ...synthetic.map(() => 1)] };
}
