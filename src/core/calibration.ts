import type { OperatingPoint, OperatingThreshold, ThresholdTable } from './types';

const TARGET_FPR: Record<Exclude<OperatingPoint, 'default_0_50'>, number> = {
  fpr_1pct: 0.01,
  fpr_0_5pct: 0.005,
  fpr_0_1pct: 0.001,
};

export function percentile(values: readonly number[], pct: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const rank = (pct / 100) * (sorted.length - 1);
  const low = Math.floor(rank);
  const high = Math.ceil(rank);
  return sorted[low] + (sorted[high] - sorted[low]) * (rank - low);
}

function rateAtOrAbove(scores: readonly number[], threshold: number): number {
  return scores.length === 0 ? 0 : scores.filter((s) => s >= threshold).length / scores.length;
}

/**
 * Lowest threshold whose false-positive rate on benign calibration scores does not exceed the
 * target. Identical commands get identical scores, so the cut always falls between distinct values.
 */
function thresholdFor(scores: readonly number[], target: number): OperatingThreshold {
  const distinct = [...new Set(scores)].sort((a, b) => b - a);
  let threshold = Math.min(1, distinct[0] + 0.001);
  for (let i = 0; i < distinct.length; i++) {
    const below = distinct[i + 1] ?? distinct[i] - 0.001;
    const candidate = (distinct[i] + below) / 2;
    if (rateAtOrAbove(scores, candidate) > target) break;
    threshold = candidate;
  }
  return {
    threshold,
    calibration_fpr: rateAtOrAbove(scores, threshold),
    resolvable: scores.length * target >= 1,
  };
}

export function calibrate(benignScores: readonly number[]): ThresholdTable {
  if (benignScores.length === 0) throw new Error('Cannot calibrate on zero benign scores.');
  return {
    fpr_1pct: thresholdFor(benignScores, TARGET_FPR.fpr_1pct),
    fpr_0_5pct: thresholdFor(benignScores, TARGET_FPR.fpr_0_5pct),
    fpr_0_1pct: thresholdFor(benignScores, TARGET_FPR.fpr_0_1pct),
    default_0_50: {
      threshold: 0.5,
      calibration_fpr: rateAtOrAbove(benignScores, 0.5),
      resolvable: true,
    },
  };
}
