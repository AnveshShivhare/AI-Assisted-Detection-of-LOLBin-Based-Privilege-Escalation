import {
  countSensitivePaths,
  encodedBlobRatio,
  findExecCues,
  shannonEntropy,
  specialCharRatio,
  usesStagingPath,
  type ExecCue,
} from './cues';
import { createRng } from './rng';
import type { AuditEvent, WindowScope } from './types';

export const SVD_DIMENSIONS = 5;
const MAX_VOCABULARY = 400;
const MAX_TRACKED_SCOPES = 4096;

const POINT_FEATURES = [
  'entropy',
  'special_char_ratio',
  'log_length',
  'log_arg_count',
  'encoded_blob_ratio',
  'exec_cue_count',
  'binary_surprisal',
  'lineage_surprisal',
  'unknown_token_ratio',
  'privilege_transition',
  'effective_root',
  'sensitive_path_count',
  'staging_path',
  'svd_1',
  'svd_2',
  'svd_3',
  'svd_4',
  'svd_5',
] as const;

export const WINDOW_FEATURES = [
  'win_max_exec_cues',
  'win_max_lineage_surprisal',
  'win_mean_binary_surprisal',
  'win_max_unknown_tokens',
  'win_max_entropy',
  'win_transition_ratio',
  'win_escalated',
  'win_sensitive_paths',
  'win_distinct_binaries',
  'binary_changed',
  'entropy_delta',
  'length_acceleration',
] as const;

export type FeatureName = (typeof POINT_FEATURES)[number] | (typeof WINDOW_FEATURES)[number];

/** Features removed for the "without structural cues" ablation variant. */
export const EXEC_CUE_FEATURES: readonly FeatureName[] = ['exec_cue_count', 'win_max_exec_cues'];

export function featureNames(
  windowSize: number,
  dropped: readonly FeatureName[] = []
): FeatureName[] {
  const all: FeatureName[] =
    windowSize > 1 ? [...POINT_FEATURES, ...WINDOW_FEATURES] : [...POINT_FEATURES];
  return all.filter((name) => !dropped.includes(name));
}

/** Everything learned from benign training commands. Plain data, so it freezes into JSON as is. */
export interface BaselineState {
  event_count: number;
  binary_counts: Record<string, number>;
  parent_counts: Record<string, number>;
  lineage_counts: Record<string, number>;
  vocabulary: string[];
  idf: number[];
  /** `projection[term][component]`: right singular vectors of the benign TF-IDF matrix. */
  projection: number[][];
}

/** Lower-cased words plus adjacent pairs. Digits collapse to `0` so PIDs and dates do not matter. */
function tokenize(commandLine: string): string[] {
  const words = (commandLine.toLowerCase().match(/[a-z]+|\d+|[^\sa-z\d]/g) ?? []).map((w) =>
    /^\d/.test(w) ? '0' : w
  );
  const pairs = words.slice(1).map((word, i) => `${words[i]} ${word}`);
  return [...words, ...pairs];
}

function round(value: number, digits: number): number {
  return Number(value.toFixed(digits));
}

/**
 * Top eigenvectors of AᵀA (the right singular vectors of A) by orthogonal iteration.
 * Seeded, run to convergence, and sign-fixed, so the same corpus always gives the same basis.
 */
function truncatedSvd(rows: Array<{ terms: Array<[number, number]>; weight: number }>, size: number) {
  const gram = Array.from({ length: size }, () => new Float64Array(size));
  for (const { terms, weight } of rows) {
    for (const [i, a] of terms) for (const [j, b] of terms) gram[i][j] += weight * a * b;
  }
  const rng = createRng(42);
  let basis = Array.from({ length: SVD_DIMENSIONS }, () =>
    Float64Array.from({ length: size }, () => rng() * 2 - 1)
  );
  const orthonormalize = (vectors: Float64Array[]): void => {
    vectors.forEach((v, k) => {
      for (let pass = 0; pass < 2; pass++) {
        for (const u of vectors.slice(0, k)) {
          let dot = 0;
          for (let i = 0; i < size; i++) dot += u[i] * v[i];
          for (let i = 0; i < size; i++) v[i] -= dot * u[i];
        }
      }
      const norm = Math.hypot(...v);
      if (norm > 1e-12) for (let i = 0; i < size; i++) v[i] /= norm;
      else v.fill(0);
    });
  };
  orthonormalize(basis);
  for (let iteration = 0; iteration < 300; iteration++) {
    const next = basis.map((v) =>
      Float64Array.from(gram, (row) => {
        let sum = 0;
        for (let i = 0; i < size; i++) sum += row[i] * v[i];
        return sum;
      })
    );
    orthonormalize(next);
    let drift = 0;
    next.forEach((v, k) => {
      let dot = 0;
      for (let i = 0; i < size; i++) dot += v[i] * basis[k][i];
      drift = Math.max(drift, 1 - Math.abs(dot));
    });
    basis = next;
    if (drift < 1e-10) break;
  }
  for (const v of basis) {
    let peak = 0;
    for (const x of v) if (Math.abs(x) > Math.abs(peak)) peak = x;
    if (peak < 0) for (let i = 0; i < size; i++) v[i] = -v[i];
  }
  return Array.from({ length: size }, (_, term) => basis.map((v) => round(v[term], 6)));
}

function increment(counts: Map<string, number>, key: string): void {
  counts.set(key, (counts.get(key) ?? 0) + 1);
}

/** Benign command profile: name and lineage frequencies, vocabulary, IDF weights, SVD basis. */
export class CommandBaseline {
  // Maps, not plain objects: a binary named `constructor` must count as unseen.
  private readonly termIndex: Map<string, number>;
  private readonly binaries: Map<string, number>;
  private readonly parents: Map<string, number>;
  private readonly lineage: Map<string, number>;

  private constructor(readonly state: Readonly<BaselineState>) {
    this.termIndex = new Map(state.vocabulary.map((term, i) => [term, i]));
    this.binaries = new Map(Object.entries(state.binary_counts));
    this.parents = new Map(Object.entries(state.parent_counts));
    this.lineage = new Map(Object.entries(state.lineage_counts));
  }

  static fit(benign: readonly AuditEvent[]): CommandBaseline {
    if (benign.length === 0) throw new Error('Cannot fit a baseline on zero benign events.');
    const binaries = new Map<string, number>();
    const parents = new Map<string, number>();
    const lineage = new Map<string, number>();
    const commands = new Map<string, number>();
    for (const event of benign) {
      increment(binaries, event.binary);
      increment(parents, event.parent_binary);
      increment(lineage, `${event.parent_binary}>${event.binary}`);
      increment(commands, event.command_line);
    }
    const documentFrequency = new Map<string, number>();
    for (const [command, n] of commands) {
      for (const term of new Set(tokenize(command))) {
        documentFrequency.set(term, (documentFrequency.get(term) ?? 0) + n);
      }
    }
    const vocabulary = [...documentFrequency]
      .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
      .slice(0, MAX_VOCABULARY)
      .map(([term]) => term);
    const idf = vocabulary.map((term) =>
      round(Math.log((1 + benign.length) / (1 + documentFrequency.get(term)!)) + 1, 6)
    );
    const draft: BaselineState = {
      event_count: benign.length,
      binary_counts: Object.fromEntries(binaries),
      parent_counts: Object.fromEntries(parents),
      lineage_counts: Object.fromEntries(lineage),
      vocabulary,
      idf,
      projection: [],
    };
    const vectorizer = new CommandBaseline(draft);
    const rows = [...commands].map(([command, weight]) => ({
      terms: vectorizer.tfidf(command).terms,
      weight,
    }));
    return new CommandBaseline({ ...draft, projection: truncatedSvd(rows, vocabulary.length) });
  }

  static load(state: BaselineState): CommandBaseline {
    return new CommandBaseline(state);
  }

  /** L2-normalised TF-IDF row, plus the share of tokens never kept from benign training. */
  tfidf(command: string): { terms: Array<[number, number]>; unknown: number } {
    const tokens = tokenize(command);
    const counts = new Map<number, number>();
    let unknown = 0;
    for (const token of tokens) {
      const index = this.termIndex.get(token);
      if (index === undefined) unknown++;
      else counts.set(index, (counts.get(index) ?? 0) + 1);
    }
    const terms = [...counts].map(([i, n]): [number, number] => [i, n * this.state.idf[i]]);
    const norm = Math.hypot(...terms.map(([, w]) => w)) || 1;
    return {
      terms: terms.map(([i, w]) => [i, w / norm]),
      unknown: tokens.length > 0 ? unknown / tokens.length : 0,
    };
  }

  embed(terms: ReadonlyArray<[number, number]>): number[] {
    const out = new Array<number>(SVD_DIMENSIONS).fill(0);
    for (const [i, w] of terms) {
      const row = this.state.projection[i];
      for (let k = 0; k < SVD_DIMENSIONS; k++) out[k] += w * row[k];
    }
    return out;
  }

  /** Bits of surprise at seeing this binary at all, Laplace-smoothed. */
  binarySurprisal(binary: string): number {
    const seen = this.binaries.get(binary) ?? 0;
    return -Math.log2((seen + 1) / (this.state.event_count + this.binaries.size + 1));
  }

  /** Bits of surprise at this parent starting this child, Laplace-smoothed. */
  lineageSurprisal(parent: string, binary: string): number {
    const pair = this.lineage.get(`${parent}>${binary}`) ?? 0;
    const total = this.parents.get(parent) ?? 0;
    return -Math.log2((pair + 1) / (total + this.binaries.size + 1));
  }
}

interface HistoryItem {
  event: AuditEvent;
  point: Record<(typeof POINT_FEATURES)[number], number>;
}

export interface WindowedFeatures {
  values: Record<FeatureName, number>;
  /** The events behind the window features, oldest first, ending with this one. */
  window: AuditEvent[];
  window_commands: string[];
  exec_cues: ExecCue[];
}

/** The audit session, or the parent process for daemons and boot jobs that have no session. */
function scopeKey(event: AuditEvent, scope: WindowScope): string {
  if (scope === 'host') return event.host;
  if (event.session_id === 'audit_ses_unset') return `${event.host}/ppid_${event.ppid}`;
  return `${event.host}/${event.session_id}`;
}

/**
 * Turns events into features one at a time, remembering the last N commands per scope.
 * Batch scoring and live streaming both run through this class.
 */
export class WindowTracker {
  private readonly history = new Map<string, HistoryItem[]>();

  constructor(
    private readonly baseline: CommandBaseline,
    private readonly windowSize: number,
    private readonly scope: WindowScope
  ) {}

  get activeScopes(): number {
    return this.history.size;
  }

  push(event: AuditEvent): WindowedFeatures {
    const key = scopeKey(event, this.scope);
    const previous = this.history.get(key) ?? [];
    const cues = findExecCues(event.argv);
    const item: HistoryItem = {
      event,
      point: this.pointFeatures(event, cues.length),
    };
    const window = [...previous, item].slice(-this.windowSize);

    // Re-insert so the map stays ordered by last use, then drop the stalest scope.
    this.history.delete(key);
    this.history.set(key, window);
    if (this.history.size > MAX_TRACKED_SCOPES) {
      this.history.delete(this.history.keys().next().value!);
    }
    return {
      values: { ...item.point, ...windowFeatures(window) },
      window: window.map((h) => h.event),
      window_commands: window.slice(0, -1).map((h) => h.event.command_line),
      exec_cues: cues,
    };
  }

  private pointFeatures(event: AuditEvent, cueCount: number): HistoryItem['point'] {
    const command = event.command_line;
    const { terms, unknown } = this.baseline.tfidf(command);
    const [svd_1, svd_2, svd_3, svd_4, svd_5] = this.baseline.embed(terms);
    return {
      entropy: shannonEntropy(command),
      special_char_ratio: specialCharRatio(command),
      log_length: Math.log1p(command.length),
      log_arg_count: Math.log1p(event.argv.length),
      encoded_blob_ratio: encodedBlobRatio(command),
      exec_cue_count: cueCount,
      binary_surprisal: this.baseline.binarySurprisal(event.binary),
      lineage_surprisal: this.baseline.lineageSurprisal(event.parent_binary, event.binary),
      unknown_token_ratio: unknown,
      privilege_transition: event.uid !== 0 && event.euid === 0 ? 1 : 0,
      effective_root: event.euid === 0 ? 1 : 0,
      sensitive_path_count: countSensitivePaths(command, event.file_paths),
      staging_path: usesStagingPath(command) ? 1 : 0,
      svd_1,
      svd_2,
      svd_3,
      svd_4,
      svd_5,
    };
  }
}

function windowFeatures(
  window: readonly HistoryItem[]
): Record<(typeof WINDOW_FEATURES)[number], number> {
  const current = window[window.length - 1];
  const before = window[window.length - 2];
  const max = (name: keyof HistoryItem['point']) => Math.max(...window.map((h) => h.point[name]));
  const mean = (name: keyof HistoryItem['point']) =>
    window.reduce((sum, h) => sum + h.point[name], 0) / window.length;
  const escalated = window.some(
    (h, i) => h.event.euid === 0 && window.slice(0, i).some((earlier) => earlier.event.euid !== 0)
  );
  return {
    win_max_exec_cues: max('exec_cue_count'),
    win_max_lineage_surprisal: max('lineage_surprisal'),
    win_mean_binary_surprisal: mean('binary_surprisal'),
    win_max_unknown_tokens: max('unknown_token_ratio'),
    win_max_entropy: max('entropy'),
    win_transition_ratio: mean('privilege_transition'),
    win_escalated: escalated ? 1 : 0,
    win_sensitive_paths: window.reduce((sum, h) => sum + h.point.sensitive_path_count, 0),
    win_distinct_binaries: new Set(window.map((h) => h.event.binary)).size / window.length,
    binary_changed: before && before.event.binary !== current.event.binary ? 1 : 0,
    entropy_delta: before ? current.point.entropy - before.point.entropy : 0,
    length_acceleration: before ? current.point.log_length - before.point.log_length : 0,
  };
}
