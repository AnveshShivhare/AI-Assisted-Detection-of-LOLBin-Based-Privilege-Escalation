import type {
  AuditdEvent,
  EventContextMetadata,
  SerializedExtractorState,
  WindowScope,
} from './types';

export const SENSITIVE_PATHS_LINUX = [
  '/etc/sudoers',
  '/etc/shadow',
  '/etc/passwd',
  '/etc/crontab',
  '/var/spool/cron',
  '/etc/pam.d',
  '/root',
  '/etc/ld.so.preload',
];

export const UNTRUSTED_PATH_PATTERNS = [
  'http://',
  'https://',
  'ftp://',
  '/tmp/',
  '/dev/shm/',
  '/var/tmp/',
];

export const PRIVILEGE_STRUCTURE_TOKENS = [
  'nopasswd',
  '-exec',
  'checkpoint-action',
  'setuid',
  '-perm -4000',
  '-perm -u=s',
  'sudoers',
  '/bin/sh',
  '/bin/bash',
  'chmod +s',
  'chmod u+s',
  '4755',
  'base64 -d',
  'linpeas',
];

/**
 * Generalizable structural patterns for inline interpreter subshell/exec invocation cues.
 * Intentionally targets syntax primitives (NOT hardcoded binary names/blacklists) so we can
 * rigorously evaluate real-VM awk/vim/perl/python/find misses without overfitting to binary names.
 */
export const INLINE_SUBSHELL_EXEC_REGEXES: RegExp[] = [
  /\bsystem\s*\(/i,
  /\bpopen\s*\(/i,
  /\bos\.system\s*\(/i,
  /\bsubprocess\./i,
  /\bpty\.spawn\s*\(/i,
  /\bchild_process\b/i,
  /\bexec\s*\(/i,
  /\bexec\s+['"]\/bin\//i,
  /-c\s+['"]?!/i,
  /:!\s*\/bin\//i,
  /-e\s+['"][^'"]*\b(exec|system|qx|spawn)\b/i,
  /\bbegin\s*\{[^}]*\b(system|getline|print\s*\|)/i,
  /--checkpoint-action=exec/i,
  /-exec\s+\/?(?:usr\/)?bin\//i,
  /\$\([^)]+\)/i,
  /`[^`]+`/,
];

const SPECIAL_CHARS = new Set(';|%$`\\"\'<>*&!{}()[]:^~#?-=+');

export function shannonEntropy(data: string): number {
  if (!data) return 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < data.length; i++) {
    const ch = data[i];
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = data.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function specialCharRatio(s: string): number {
  if (!s) return 0;
  let count = 0;
  for (let i = 0; i < s.length; i++) {
    if (SPECIAL_CHARS.has(s[i])) count++;
  }
  return count / s.length;
}

/**
 * Counts generalizable inline interpreter subshell/exec cues without binary blacklists.
 */
export function countInlineSubshellExecCues(commandLine: string): number {
  if (!commandLine) return 0;
  let hits = 0;
  for (const rx of INLINE_SUBSHELL_EXEC_REGEXES) {
    if (rx.test(commandLine)) hits++;
  }
  return hits;
}

function tokenizeNgrams(cmd: string): string[] {
  const lower = (cmd || '').toLowerCase();
  const rawTokens = lower.match(/\b\w+\b|[-/\\:.]+/g) || [];
  const result = [...rawTokens];
  for (let i = 0; i < rawTokens.length - 1; i++) {
    result.push(`${rawTokens[i]} ${rawTokens[i + 1]}`);
  }
  return result;
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Computes deterministic top-k right singular vectors V (shape [vocabSize, k]) of a sparse
 * L2-normalized TF-IDF matrix via deflated power iteration on A^T * A.
 */
function computeTruncatedSvdRightVectors(
  docs: Array<Array<[number, number]>>,
  vocabSize: number,
  k: number,
  seed = 42,
  maxIter = 28
): number[][] {
  const projection: number[][] = Array.from({ length: vocabSize }, () =>
    new Array<number>(k).fill(0)
  );
  if (vocabSize === 0 || docs.length === 0) return projection;

  const rng = mulberry32(seed);
  const basis: number[][] = [];

  for (let comp = 0; comp < k; comp++) {
    let v = Array.from({ length: vocabSize }, () => rng() * 2 - 1);
    const orthogonalize = (vec: number[]): boolean => {
      for (const prev of basis) {
        let dot = 0;
        for (let i = 0; i < vocabSize; i++) dot += vec[i] * prev[i];
        for (let i = 0; i < vocabSize; i++) vec[i] -= dot * prev[i];
      }
      let normSq = 0;
      for (let i = 0; i < vocabSize; i++) normSq += vec[i] * vec[i];
      const norm = Math.sqrt(normSq);
      if (norm < 1e-12) return false;
      for (let i = 0; i < vocabSize; i++) vec[i] /= norm;
      return true;
    };

    if (!orthogonalize(v)) break;

    for (let iter = 0; iter < maxIter; iter++) {
      const w = new Array<number>(vocabSize).fill(0);
      for (let d = 0; d < docs.length; d++) {
        const sparse = docs[d];
        let dot = 0;
        for (let j = 0; j < sparse.length; j++) dot += sparse[j][1] * v[sparse[j][0]];
        if (dot === 0) continue;
        for (let j = 0; j < sparse.length; j++) w[sparse[j][0]] += sparse[j][1] * dot;
      }
      if (!orthogonalize(w)) break;
      let diff = 0;
      for (let i = 0; i < vocabSize; i++) {
        const delta = Math.abs(w[i] - v[i]);
        if (delta > diff) diff = delta;
      }
      v = w;
      if (diff < 1e-4) break;
    }

    basis.push(v);
    for (let i = 0; i < vocabSize; i++) {
      projection[i][comp] = Number(v[i].toFixed(6));
    }
  }

  return projection;
}

interface HistoryEntry {
  entropy: number;
  cmd_length: number;
  token_count: number;
  priv_transition: number;
  elevated_priv: number;
  structure_hits: number;
  touched_sensitive: number;
  pair_rarity: number;
  lineage_rarity: number;
  untrusted_path_density: number;
  inline_subshell_exec_density: number;
  binary: string;
  timestamp_ms: number;
}

export interface FeatureExtractorOptions {
  windowSize?: number;
  windowScope?: WindowScope;
  /** Optional ablation flag to exclude inline_subshell_exec_density (Exp 2 awk check). */
  disableInlineExecFeature?: boolean;
}

/**
 * Deterministic Linux auditd feature extractor with session-scoped sliding windows
 * (or optional host-wide flat window ablation) and frozen zero-refit enforcement.
 */
export class AuditdFeatureExtractor {
  public windowSize: number;
  public windowScope: WindowScope;
  public disableInlineExecFeature: boolean;
  public baselineParentChildCounts = new Map<string, number>();
  public baselineProcessCounts = new Map<string, number>();
  public totalBaselineEvents = 0;
  public featureNames: string[] = [];
  public isFitted = false;
  public isFrozen = false;
  public fitCallCount = 0;

  private vocab: string[] = [];
  private vocabIndex = new Map<string, number>();
  private idfWeights: number[] = [];
  private projectionMatrix: number[][] = [];
  private readonly nlpDim = 5;
  private readonly maxVocab = 250;

  constructor(options: FeatureExtractorOptions = {}) {
    this.windowSize = Math.max(1, options.windowSize ?? 3);
    this.windowScope = options.windowScope ?? 'session';
    this.disableInlineExecFeature = Boolean(options.disableInlineExecFeature);
  }

  public freeze(): this {
    this.isFrozen = true;
    return this;
  }

  public serializeState(): SerializedExtractorState {
    if (!this.isFitted) {
      throw new Error('Cannot serialize unfitted AuditdFeatureExtractor.');
    }
    return {
      windowSize: this.windowSize,
      windowScope: this.windowScope,
      baselineParentChildCounts: Object.fromEntries(this.baselineParentChildCounts.entries()),
      baselineProcessCounts: Object.fromEntries(this.baselineProcessCounts.entries()),
      totalBaselineEvents: this.totalBaselineEvents,
      featureNames: [...this.featureNames],
      vocab: [...this.vocab],
      idfWeights: [...this.idfWeights],
      projectionMatrix: this.projectionMatrix.map((row) => [...row]),
      nlpDim: this.nlpDim,
      nlpMethod: 'truncated_svd_power_iter',
    };
  }

  public static fromSerializedState(
    state: SerializedExtractorState,
    freeze = true
  ): AuditdFeatureExtractor {
    const ext = new AuditdFeatureExtractor({
      windowSize: state.windowSize,
      windowScope: state.windowScope || 'session',
    });
    ext.baselineParentChildCounts = new Map(Object.entries(state.baselineParentChildCounts || {}));
    ext.baselineProcessCounts = new Map(Object.entries(state.baselineProcessCounts || {}));
    ext.totalBaselineEvents = state.totalBaselineEvents;
    ext.featureNames = [...(state.featureNames || [])];
    ext.vocab = [...(state.vocab || [])];
    ext.vocabIndex = new Map();
    ext.vocab.forEach((term, idx) => ext.vocabIndex.set(term, idx));
    ext.idfWeights = [...(state.idfWeights || [])];
    ext.projectionMatrix = (state.projectionMatrix || []).map((r) => [...r]);
    ext.isFitted = true;
    if (freeze) ext.freeze();
    return ext;
  }

  public fit(benignEvents: AuditdEvent[]): this {
    if (this.isFrozen) {
      throw new Error(
        'Zero-refit violation: cannot call fit() on a frozen AuditdFeatureExtractor.'
      );
    }
    if (benignEvents.length === 0) {
      throw new Error('Cannot fit AuditdFeatureExtractor on an empty benign dataset.');
    }
    this.fitCallCount++;
    this.baselineParentChildCounts.clear();
    this.baselineProcessCounts.clear();
    this.totalBaselineEvents = benignEvents.length;

    const docFreq = new Map<string, number>();
    const totalFreq = new Map<string, number>();
    const tokenizedDocs: string[][] = [];

    for (const ev of benignEvents) {
      const parent = (ev.parent_binary || 'unknown').toLowerCase();
      const child = (ev.binary || 'unknown').toLowerCase();
      const pair = `${parent}->${child}`;
      this.baselineParentChildCounts.set(pair, (this.baselineParentChildCounts.get(pair) || 0) + 1);
      this.baselineProcessCounts.set(child, (this.baselineProcessCounts.get(child) || 0) + 1);

      const toks = tokenizeNgrams(ev.command_line || '');
      tokenizedDocs.push(toks);
      const seen = new Set<string>();
      for (const tok of toks) {
        totalFreq.set(tok, (totalFreq.get(tok) || 0) + 1);
        if (!seen.has(tok)) {
          seen.add(tok);
          docFreq.set(tok, (docFreq.get(tok) || 0) + 1);
        }
      }
    }

    const topTerms = Array.from(totalFreq.entries())
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, this.maxVocab)
      .map(([term]) => term);

    this.vocab = topTerms;
    this.vocabIndex.clear();
    this.idfWeights = [];
    const nDocs = Math.max(1, benignEvents.length);
    topTerms.forEach((term, idx) => {
      this.vocabIndex.set(term, idx);
      const df = docFreq.get(term) || 1;
      this.idfWeights.push(Math.log((1 + nDocs) / (1 + df)) + 1);
    });

    const sparseDocs: Array<Array<[number, number]>> = [];
    for (const toks of tokenizedDocs) {
      if (toks.length === 0) continue;
      const tf = new Map<number, number>();
      for (const tok of toks) {
        const idx = this.vocabIndex.get(tok);
        if (idx !== undefined) tf.set(idx, (tf.get(idx) || 0) + 1);
      }
      if (tf.size === 0) continue;
      let normSq = 0;
      const weighted: Array<[number, number]> = [];
      for (const [idx, count] of tf.entries()) {
        const w = count * this.idfWeights[idx];
        weighted.push([idx, w]);
        normSq += w * w;
      }
      const norm = Math.sqrt(normSq) || 1;
      for (let i = 0; i < weighted.length; i++) weighted[i][1] /= norm;
      sparseDocs.push(weighted);
    }

    this.projectionMatrix = computeTruncatedSvdRightVectors(
      sparseDocs,
      topTerms.length,
      this.nlpDim,
      42
    );

    this.isFitted = true;
    return this;
  }

  private computeNlpEmbedding(cmd: string): number[] {
    const emb = new Array<number>(this.nlpDim).fill(0);
    if (this.vocabIndex.size === 0) return emb;

    const toks = tokenizeNgrams(cmd);
    if (toks.length === 0) return emb;

    const tf = new Map<number, number>();
    for (const tok of toks) {
      const idx = this.vocabIndex.get(tok);
      if (idx !== undefined) tf.set(idx, (tf.get(idx) || 0) + 1);
    }
    if (tf.size === 0) return emb;

    let normSq = 0;
    const weighted = new Map<number, number>();
    for (const [idx, count] of tf.entries()) {
      const w = count * this.idfWeights[idx];
      weighted.set(idx, w);
      normSq += w * w;
    }
    const norm = Math.sqrt(normSq) || 1;

    for (const [idx, w] of weighted.entries()) {
      const unitW = w / norm;
      const proj = this.projectionMatrix[idx];
      if (!proj) continue;
      for (let d = 0; d < this.nlpDim; d++) {
        emb[d] += unitW * proj[d];
      }
    }
    return emb;
  }

  private computeScopeKey(ev: AuditdEvent): string {
    if (this.windowScope === 'host_flat') {
      return `host_flat:${ev.host || 'srv-linux'}`;
    }
    // Session-scoped using audit_ses_* when present, falling back to ppid lineage
    const ses = (ev.session_id || '').trim();
    if (ses && ses !== 'audit_ses_unset' && ses !== 'audit_ses_4294967295') {
      return `${ev.host || 'srv-linux'}:${ses}`;
    }
    return `${ev.host || 'srv-linux'}:ppid_${ev.ppid}`;
  }

  private computeIsolatedFeatures(
    ev: AuditdEvent,
    nlpEmb: number[],
    processTreeDepth: number
  ): Record<string, number> {
    const cmd = ev.command_line || '';
    const lowerCmd = cmd.toLowerCase();
    const parent = (ev.parent_binary || 'unknown').toLowerCase();
    const child = (ev.binary || 'unknown').toLowerCase();
    const pair = `${parent}->${child}`;

    const procCount = this.baselineProcessCounts.get(child) || 0;
    const pairCount = this.baselineParentChildCounts.get(pair) || 0;

    const lineageRarity = procCount > 0 ? 1.0 - pairCount / procCount : 1.0;
    const pairRarity =
      this.totalBaselineEvents > 0 ? 1.0 - pairCount / (this.totalBaselineEvents + 1) : 0.5;
    const procRarity =
      this.totalBaselineEvents > 0 ? 1.0 - procCount / (this.totalBaselineEvents + 1) : 0.5;

    const cmdLen = cmd.length;
    const entropy = shannonEntropy(cmd);
    const specRatio = specialCharRatio(cmd);
    const tokenCount = Math.max(1, lowerCmd.trim() ? lowerCmd.trim().split(/\s+/).length : 0);

    let structureHits = 0;
    for (const tok of PRIVILEGE_STRUCTURE_TOKENS) {
      if (lowerCmd.includes(tok)) structureHits++;
    }

    const fileTouches = (ev.file_touches || []).map((f) => String(f).toLowerCase());
    let untrustedHits = 0;
    for (const pat of UNTRUSTED_PATH_PATTERNS) {
      if (lowerCmd.includes(pat)) untrustedHits++;
      for (const ft of fileTouches) {
        if (ft.includes(pat)) untrustedHits++;
      }
    }
    const untrustedPathDensity = untrustedHits / Math.sqrt(tokenCount);

    const inlineExecHits = this.disableInlineExecFeature ? 0 : countInlineSubshellExecCues(cmd);
    const inlineExecDensity = inlineExecHits / Math.sqrt(tokenCount);

    const elevatedPriv = ev.euid === 0 ? 1.0 : 0.0;
    const privTransition = ev.uid !== ev.euid && ev.euid === 0 ? 1.0 : 0.0;
    const sudoInvoked = lowerCmd.includes('sudo') || child === 'sudo' ? 1.0 : 0.0;

    let touchedSensitive = 0.0;
    for (const f of fileTouches) {
      if (SENSITIVE_PATHS_LINUX.some((sf) => f.includes(sf))) {
        touchedSensitive = 1.0;
        break;
      }
    }
    if (touchedSensitive === 0 && SENSITIVE_PATHS_LINUX.some((sf) => lowerCmd.includes(sf))) {
      touchedSensitive = 1.0;
    }

    return {
      entropy,
      special_char_ratio: specRatio,
      cmd_length: cmdLen,
      token_count: tokenCount,
      lineage_rarity: lineageRarity,
      pair_rarity: pairRarity,
      proc_rarity: procRarity,
      process_tree_depth: processTreeDepth,
      elevated_priv: elevatedPriv,
      priv_transition: privTransition,
      sudo_invoked: sudoInvoked,
      touched_sensitive: touchedSensitive,
      structure_hits: structureHits,
      untrusted_path_density: untrustedPathDensity,
      inline_subshell_exec_density: inlineExecDensity,
      svd_0: nlpEmb[0],
      svd_1: nlpEmb[1],
      svd_2: nlpEmb[2],
      svd_3: nlpEmb[3],
      svd_4: nlpEmb[4],
    };
  }

  public transform(
    events: AuditdEvent[],
    overrideWindowSize?: number,
    overrideScope?: WindowScope
  ): { X: number[][]; featureNames: string[]; metadataList: EventContextMetadata[] } {
    if (!this.isFitted) {
      throw new Error('AuditdFeatureExtractor must be fit on benign baseline before transform.');
    }

    const winSize = Math.max(1, overrideWindowSize ?? this.windowSize);
    const scope = overrideScope ?? this.windowScope;
    const histories = new Map<string, HistoryEntry[]>();
    const cmdHistories = new Map<string, string[]>();
    const pidTrees = new Map<string, Map<number, number>>();

    const featureRows: Array<Record<string, number>> = [];
    const metadataList: EventContextMetadata[] = [];

    for (const ev of events) {
      const scopeKey =
        scope === 'host_flat'
          ? `host_flat:${ev.host || 'srv-linux'}`
          : this.computeScopeKey(ev);

      if (!pidTrees.has(scopeKey)) pidTrees.set(scopeKey, new Map());
      const tree = pidTrees.get(scopeKey)!;
      if (ev.pid && ev.ppid) tree.set(ev.pid, ev.ppid);

      let depth = 1;
      let curr = ev.ppid;
      const visited = new Set<number>([ev.pid]);
      while (tree.has(curr) && !visited.has(curr) && depth < 16) {
        visited.add(curr);
        curr = tree.get(curr)!;
        depth++;
      }

      const nlpEmb = this.computeNlpEmbedding(ev.command_line || '');
      const isoFeats = this.computeIsolatedFeatures(ev, nlpEmb, depth);
      const tsMs = Date.parse(ev.timestamp || '') || 0;
      const cName = (ev.binary || 'unknown').toLowerCase();

      if (!histories.has(scopeKey)) histories.set(scopeKey, []);
      if (!cmdHistories.has(scopeKey)) cmdHistories.set(scopeKey, []);

      const history = histories.get(scopeKey)!;
      const cmdHistory = cmdHistories.get(scopeKey)!;
      const prevWindowCmds = [...cmdHistory];

      cmdHistory.push(ev.command_line || '');
      if (cmdHistory.length > winSize) cmdHistory.shift();

      let row: Record<string, number>;
      if (winSize === 1) {
        row = { ...isoFeats };
        history.push({
          entropy: isoFeats.entropy,
          cmd_length: isoFeats.cmd_length,
          token_count: isoFeats.token_count,
          priv_transition: isoFeats.priv_transition,
          elevated_priv: isoFeats.elevated_priv,
          structure_hits: isoFeats.structure_hits,
          touched_sensitive: isoFeats.touched_sensitive,
          pair_rarity: isoFeats.pair_rarity,
          lineage_rarity: isoFeats.lineage_rarity,
          untrusted_path_density: isoFeats.untrusted_path_density,
          inline_subshell_exec_density: isoFeats.inline_subshell_exec_density,
          binary: cName,
          timestamp_ms: tsMs,
        });
        if (history.length > 1) history.shift();
      } else {
        let entropyDelta = 0;
        let tokenAcceleration = 0;
        let privEscalatedInWindow = 0;
        let binaryChanged = 0;
        let interEventDeltaMs = 5000;
        let burstFreq = 0.2;

        if (history.length > 0) {
          const prev = history[history.length - 1];
          entropyDelta = isoFeats.entropy - prev.entropy;
          tokenAcceleration = isoFeats.token_count - prev.token_count;
          const hadUnpriv = history.some((h) => h.elevated_priv === 0);
          privEscalatedInWindow =
            hadUnpriv && (isoFeats.elevated_priv === 1 || isoFeats.priv_transition === 1) ? 1 : 0;
          binaryChanged = cName !== prev.binary ? 1 : 0;
          interEventDeltaMs =
            prev.timestamp_ms > 0 && tsMs > 0 ? Math.max(0, tsMs - prev.timestamp_ms) : 5000;
          burstFreq = 1000 / Math.max(interEventDeltaMs, 50);
        }

        history.push({
          entropy: isoFeats.entropy,
          cmd_length: isoFeats.cmd_length,
          token_count: isoFeats.token_count,
          priv_transition: isoFeats.priv_transition,
          elevated_priv: isoFeats.elevated_priv,
          structure_hits: isoFeats.structure_hits,
          touched_sensitive: isoFeats.touched_sensitive,
          pair_rarity: isoFeats.pair_rarity,
          lineage_rarity: isoFeats.lineage_rarity,
          untrusted_path_density: isoFeats.untrusted_path_density,
          inline_subshell_exec_density: isoFeats.inline_subshell_exec_density,
          binary: cName,
          timestamp_ms: tsMs,
        });
        if (history.length > winSize) history.shift();

        const len = history.length;
        row = {
          ...isoFeats,
          win_avg_entropy: history.reduce((a, h) => a + h.entropy, 0) / len,
          win_max_entropy: Math.max(...history.map((h) => h.entropy)),
          win_avg_length: history.reduce((a, h) => a + h.cmd_length, 0) / len,
          win_max_length: Math.max(...history.map((h) => h.cmd_length)),
          win_max_priv_transition: Math.max(...history.map((h) => h.priv_transition)),
          win_max_elevated: Math.max(...history.map((h) => h.elevated_priv)),
          win_cumulative_structure: history.reduce((a, h) => a + h.structure_hits, 0),
          win_cumulative_sensitive: history.reduce((a, h) => a + h.touched_sensitive, 0),
          win_max_pair_rarity: Math.max(...history.map((h) => h.pair_rarity)),
          win_max_lineage_rarity: Math.max(...history.map((h) => h.lineage_rarity)),
          win_max_untrusted_density: Math.max(...history.map((h) => h.untrusted_path_density)),
          win_max_inline_exec_density: Math.max(
            ...history.map((h) => h.inline_subshell_exec_density)
          ),
          win_cum_inline_exec_density: history.reduce(
            (a, h) => a + h.inline_subshell_exec_density,
            0
          ),
          win_size_current: len,
          entropy_delta: entropyDelta,
          token_acceleration: tokenAcceleration,
          priv_escalated_in_window: privEscalatedInWindow,
          binary_changed: binaryChanged,
          inter_event_delta_ms: interEventDeltaMs,
          command_burst_frequency: burstFreq,
        };
      }

      featureRows.push(row);
      metadataList.push({
        event_id: ev.event_id,
        timestamp: ev.timestamp,
        host: ev.host,
        pid: ev.pid,
        ppid: ev.ppid,
        uid: ev.uid,
        euid: ev.euid,
        session_id: ev.session_id,
        binary: ev.binary,
        parent_binary: ev.parent_binary,
        command_line: ev.command_line,
        cwd: ev.cwd,
        syscall: ev.syscall,
        success: ev.success,
        key: ev.key,
        source_provenance: ev.source_provenance,
        sliding_window_commands: prevWindowCmds,
        window_scope: scope,
        window_size: winSize,
        raw_event: ev.raw_event || '',
      });
    }

    const featureNames =
      this.featureNames.length > 0 && winSize === this.windowSize
        ? this.featureNames
        : featureRows.length > 0
          ? Object.keys(featureRows[0])
          : [];
    if (this.featureNames.length === 0 && !this.isFrozen) {
      this.featureNames = featureNames;
    }

    const X = featureRows.map((r) => featureNames.map((f) => r[f] ?? 0));
    return { X, featureNames, metadataList };
  }

  /**
   * Computes a single streaming event vector against a caller-supplied per-session ring buffer
   * (zero refit, O(N) per event) for POST /api/ingest/live.
   */
  public transformStreamingEvent(
    ev: AuditdEvent,
    sessionBuffer: AuditdEvent[]
  ): { xVec: number[]; metadata: EventContextMetadata } {
    const windowInput = [...sessionBuffer, ev];
    const { X, metadataList } = this.transform(windowInput, this.windowSize, this.windowScope);
    const lastIdx = X.length - 1;
    return {
      xVec: X[lastIdx],
      metadata: metadataList[lastIdx],
    };
  }
}
