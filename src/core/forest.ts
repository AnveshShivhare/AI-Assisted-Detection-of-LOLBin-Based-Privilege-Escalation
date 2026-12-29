import { createRng, sampleIndices, standardNormal, type Rng } from './rng';
import type { DetectorId } from './types';

/**
 * Isolation Forest (Liu et al., ICDM 2008 / TKDD 2012) and Extended Isolation Forest
 * (Hariri et al., TKDE 2021), scored with the original s(x) = 2^(-E[h(x)] / c(psi)).
 *
 * Difference that matters here: iForest only ever splits on features that vary in benign training,
 * so a value it has never seen on a constant feature is invisible to it. EIF hyperplanes give every
 * feature a weight, so the same value still moves the point.
 */

/** Nodes in parallel arrays. `left[i] === -1` marks a leaf holding `size[i]` training points. */
interface TreeShape {
  left: number[];
  right: number[];
  size: number[];
}
export interface AxisTree extends TreeShape {
  feature: number[];
  cut: number[];
}
export interface ObliqueTree extends TreeShape {
  /** Hyperplane normal per node (empty for leaves). A point goes left when w·x <= offset. */
  normal: number[][];
  offset: number[];
}

interface ForestBase {
  trees_count: number;
  subsample: number;
  seed: number;
}
export interface IsolationForestState extends ForestBase {
  kind: 'iforest';
  trees: AxisTree[];
}
export interface ExtendedIsolationForestState extends ForestBase {
  kind: 'eif';
  /** 0 behaves like iForest; `features - 1` is the fully extended forest. */
  extension_level: number;
  trees: ObliqueTree[];
}
export type ForestState = IsolationForestState | ExtendedIsolationForestState;

export interface ForestOptions {
  trees?: number;
  subsample?: number;
  seed?: number;
  /** EIF only. Defaults to fully extended. */
  extensionLevel?: number;
}

const EULER_GAMMA = 0.5772156649015329;

/** Average path length of an unsuccessful search in a binary tree of n points. */
export function averagePathLength(n: number): number {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  return 2 * (Math.log(n - 1) + EULER_GAMMA) - (2 * (n - 1)) / n;
}

function round(value: number, digits: number): number {
  return Number(value.toFixed(digits));
}

function columnRange(X: number[][], rows: number[], column: number): [number, number] {
  let min = Infinity;
  let max = -Infinity;
  for (const r of rows) {
    const v = X[r][column];
    if (v < min) min = v;
    if (v > max) max = v;
  }
  return [min, max];
}

function growAxisTree(X: number[][], rows: number[], limit: number, rng: Rng): AxisTree {
  const tree: AxisTree = { left: [], right: [], size: [], feature: [], cut: [] };
  const grow = (subset: number[], depth: number): number => {
    const id = tree.size.length;
    tree.size.push(subset.length);
    tree.left.push(-1);
    tree.right.push(-1);
    tree.feature.push(-1);
    tree.cut.push(0);
    if (depth >= limit || subset.length <= 1) return id;

    const splittable: Array<[number, number, number]> = [];
    for (let f = 0; f < X[0].length; f++) {
      const [min, max] = columnRange(X, subset, f);
      if (max > min) splittable.push([f, min, max]);
    }
    if (splittable.length === 0) return id;
    const [feature, min, max] = splittable[Math.floor(rng() * splittable.length)];
    let cut = round(min + rng() * (max - min), 6);
    if (cut <= min || cut > max) cut = max; // rounding must not empty a side
    const goesLeft = subset.filter((r) => X[r][feature] < cut);
    const goesRight = subset.filter((r) => X[r][feature] >= cut);
    tree.feature[id] = feature;
    tree.cut[id] = cut;
    tree.left[id] = grow(goesLeft, depth + 1);
    tree.right[id] = grow(goesRight, depth + 1);
    return id;
  };
  grow(rows, 0);
  return tree;
}

function dot(w: readonly number[], x: readonly number[]): number {
  let sum = 0;
  for (let i = 0; i < w.length; i++) sum += w[i] * x[i];
  return sum;
}

function growObliqueTree(
  X: number[][],
  rows: number[],
  limit: number,
  extensionLevel: number,
  rng: Rng
): ObliqueTree {
  const d = X[0].length;
  const tree: ObliqueTree = { left: [], right: [], size: [], normal: [], offset: [] };
  const grow = (subset: number[], depth: number): number => {
    const id = tree.size.length;
    tree.size.push(subset.length);
    tree.left.push(-1);
    tree.right.push(-1);
    tree.normal.push([]);
    tree.offset.push(0);
    if (depth >= limit || subset.length <= 1) return id;

    // Random slope over all features, with (d - extensionLevel - 1) coordinates zeroed, through a
    // point drawn uniformly from the node's bounding box. One side may be empty, as in the paper.
    const normal = Array.from({ length: d }, () => round(standardNormal(rng), 4));
    for (const i of sampleIndices(d, d - extensionLevel - 1, rng)) normal[i] = 0;
    let offset = 0;
    for (let f = 0; f < d; f++) {
      const [min, max] = columnRange(X, subset, f);
      offset += normal[f] * (min + rng() * (max - min));
    }
    offset = round(offset, 6);
    const goesLeft: number[] = [];
    const goesRight: number[] = [];
    for (const r of subset) (dot(normal, X[r]) <= offset ? goesLeft : goesRight).push(r);
    tree.normal[id] = normal;
    tree.offset[id] = offset;
    tree.left[id] = grow(goesLeft, depth + 1);
    tree.right[id] = grow(goesRight, depth + 1);
    return id;
  };
  grow(rows, 0);
  return tree;
}

/** Fits on standardised benign rows. Only training code may call this. */
export function fitForest(kind: DetectorId, X: number[][], options: ForestOptions = {}): ForestState {
  if (X.length < 2) throw new Error('An isolation forest needs at least two training rows.');
  const trees_count = options.trees ?? 150;
  const subsample = Math.min(options.subsample ?? 256, X.length);
  const seed = options.seed ?? 42;
  const limit = Math.ceil(Math.log2(subsample));
  const rng = createRng(seed);
  const base = { trees_count, subsample, seed };
  if (kind === 'iforest') {
    const trees = Array.from({ length: trees_count }, () =>
      growAxisTree(X, sampleIndices(X.length, subsample, rng), limit, rng)
    );
    return { kind, ...base, trees };
  }
  const full = X[0].length - 1;
  const extension_level = Math.max(0, Math.min(full, options.extensionLevel ?? full));
  const trees = Array.from({ length: trees_count }, () =>
    growObliqueTree(X, sampleIndices(X.length, subsample, rng), limit, extension_level, rng)
  );
  return { kind, ...base, extension_level, trees };
}

export type Scorer = (x: readonly number[]) => number;

/**
 * Packs a forest into typed arrays and returns its scoring function. Same arithmetic as walking
 * the JSON state, but several times faster, which keeps live scoring well under a millisecond.
 *
 * The score is in (0, 1]. Around 0.5 means "no distinct anomaly"; higher is more isolated.
 */
export function compileForest(forest: ForestState): Scorer {
  const roots: number[] = [];
  let nodes = 0;
  for (const tree of forest.trees) {
    roots.push(nodes);
    nodes += tree.size.length;
  }
  const left = new Int32Array(nodes);
  const right = new Int32Array(nodes);
  const leafPath = new Float64Array(nodes);
  const cut = new Float64Array(nodes);
  const feature = new Int32Array(nodes);
  const width = forest.kind === 'eif' ? Math.max(...forest.trees[0].normal.map((n) => n.length)) : 0;
  const normals = new Float64Array(nodes * width);
  forest.trees.forEach((tree, t) => {
    for (let i = 0; i < tree.size.length; i++) {
      const at = roots[t] + i;
      left[at] = tree.left[i] === -1 ? -1 : roots[t] + tree.left[i];
      right[at] = tree.right[i] === -1 ? -1 : roots[t] + tree.right[i];
      leafPath[at] = averagePathLength(tree.size[i]);
      if ('normal' in tree) {
        cut[at] = tree.offset[i];
        normals.set(tree.normal[i], at * width);
      } else {
        cut[at] = tree.cut[i];
        feature[at] = tree.feature[i];
      }
    }
  });
  const normalizer = averagePathLength(forest.subsample) * roots.length;
  const oblique = forest.kind === 'eif';

  return (x) => {
    let total = 0;
    for (const root of roots) {
      let node = root;
      let depth = 0;
      while (left[node] !== -1) {
        let goesLeft: boolean;
        if (oblique) {
          let sum = 0;
          for (let f = 0, w = node * width; f < width; f++, w++) sum += normals[w] * x[f];
          goesLeft = sum <= cut[node];
        } else {
          goesLeft = x[feature[node]] < cut[node];
        }
        node = goesLeft ? left[node] : right[node];
        depth++;
      }
      total += depth + leafPath[node];
    }
    return 2 ** (-total / normalizer);
  };
}
