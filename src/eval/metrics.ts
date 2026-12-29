export interface Rate {
  hits: number;
  total: number;
  /** null when there is nothing to measure, so a missing test never reads as a zero. */
  rate: number | null;
  /** Wilson 95% interval. Small captures give wide ones, and the report shows them. */
  ci95: [number, number] | null;
}

export function rate(hits: number, total: number): Rate {
  if (total === 0) return { hits, total, rate: null, ci95: null };
  const p = hits / total;
  const z = 1.96;
  const denominator = 1 + (z * z) / total;
  const centre = (p + (z * z) / (2 * total)) / denominator;
  const half = (z * Math.sqrt((p * (1 - p)) / total + (z * z) / (4 * total * total))) / denominator;
  return { hits, total, rate: p, ci95: [Math.max(0, centre - half), Math.min(1, centre + half)] };
}

export interface Classification {
  precision: number | null;
  recall: number | null;
  f1: number | null;
}

export function classification(tp: number, fn: number, fp: number): Classification {
  const precision = tp + fp > 0 ? tp / (tp + fp) : null;
  const recall = tp + fn > 0 ? tp / (tp + fn) : null;
  const f1 = precision !== null && recall !== null && tp > 0
    ? (2 * precision * recall) / (precision + recall)
    : recall === null ? null : 0;
  return { precision, recall, f1 };
}

/** Share of alerts that would be real if only `prevalence` of events were attacks (Axelsson). */
export function precisionAtPrevalence(
  tpr: number | null,
  fpr: number | null,
  prevalence: number
): number | null {
  if (tpr === null || fpr === null) return null;
  const real = tpr * prevalence;
  const all = real + fpr * (1 - prevalence);
  return all > 0 ? real / all : null;
}

export function mean(values: readonly number[]): number | null {
  return values.length === 0 ? null : values.reduce((a, b) => a + b, 0) / values.length;
}
