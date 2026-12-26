import type { EventMetadata, SerializedExtractorState, TelemetryEvent } from './types';

export const SENSITIVE_FILES_LINUX = [
  '/etc/sudoers',
  '/etc/shadow',
  '/etc/passwd',
  '/etc/crontab',
  '/var/spool/cron',
  '/etc/pam.d',
  '/root',
  '/tmp',
];

export const SENSITIVE_FILES_WIN = [
  'sam',
  'system',
  'security',
  'lsass.exe',
  'services.exe',
  'windows\\temp',
  'programdata',
  'system32\\config',
];

export const SUSPICIOUS_TOKENS = [
  // GTFOBins / Linux
  'nopasswd',
  '-exec',
  'checkpoint',
  'checkpoint-action',
  'pty.spawn',
  'setuid',
  '-perm -4000',
  '-perm -u=s',
  'sudoers',
  'linpeas',
  '/bin/sh',
  '/bin/bash',
  'dash',
  'suid',
  'chmod +s',
  'chmod u+s',
  'base64 -d',
  // Windows LOLBins & PrivEsc (retained for legacy synthetic reference compatibility)
  'urlcache',
  '-split',
  'scrobj.dll',
  'script.sct',
  'bypass',
  'downloadfile',
  'downloadstring',
  'privilege::debug',
  'sekurlsa',
  'binpath=',
  'icacls',
  'everyone:f',
  'grant',
  'net user',
  'whoami /priv',
  'iex',
  'invoke-expression',
  '-encodedcommand',
  'bitsadmin',
  '/transfer',
];

export const UNTRUSTED_PATH_PATTERNS = [
  'http://',
  'https://',
  'ftp://',
  '\\\\',
  'smb://',
  '\\users\\public\\',
  '\\windows\\temp\\',
  '\\appdata\\local\\temp\\',
  'c:\\temp\\',
  '\\temp\\',
  'c:/temp/',
  '/users/public/',
  '/tmp/',
  '/dev/shm/',
  '/var/tmp/',
];

export const SCRIPTLET_PROTOCOL_TOKENS = [
  'javascript:',
  'vbscript:',
  'scrobj.dll',
  'runhtmlapplication',
  '-urlcache',
  '-split',
  '-decode',
  'binpath=',
  '--checkpoint-action',
  'script.sct',
  'mshtml',
  'wscript.shell',
  'cscript',
  'wscript',
];

/**
 * Generalizable structural subshell / inline-code execution idioms inside trusted utilities.
 * Targets command-spawn syntax (not hardcoded binary+flag blacklists) to address the
 * real-data awk 'BEGIN {system(...)}' gap as well as vim/perl/python/find/tar spawns.
 */
export const INLINE_SUBSHELL_EXEC_PATTERNS = [
  'system(',
  'popen(',
  'os.system',
  'subprocess',
  'pty.spawn',
  'child_process',
  'exec(',
  'eval ',
  ':!',
  '|&',
  'begin {',
  'begin{',
  'end {',
  'end{',
  '$(',
  '--checkpoint-action=exec',
  '-exec ',
  'exec "/bin/',
  "exec '/bin/",
];

const RECON_COMMANDS = new Set([
  'whoami',
  'id',
  'hostname',
  'uname',
  'groups',
  'ls',
  'pwd',
  'env',
  'printenv',
]);

export const KNOWN_LOLBINS = new Set([
  // Linux GTFOBins (10-technique target set)
  'find',
  'awk',
  'tar',
  'vim',
  'python3',
  'perl',
  'env',
  'tee',
  'chmod',
  'curl',
  // Legacy Windows LOLBins (retained for synthetic benchmark compatibility)
  'certutil.exe',
  'mshta.exe',
  'rundll32.exe',
  'regsvr32.exe',
  'wmic.exe',
  'bitsadmin.exe',
  'powershell.exe',
]);

const SPECIAL_CHARS = new Set(';|%$`\\"\'<>*&!{}()[]:^~#?-=+');

export function shannonEntropy(data: string): number {
  if (!data) return 0.0;
  const counts = new Map<string, number>();
  for (let i = 0; i < data.length; i++) {
    const ch = data[i];
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0.0;
  const len = data.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function specialCharRatio(s: string): number {
  if (!s) return 0.0;
  let count = 0;
  for (let i = 0; i < s.length; i++) {
    if (SPECIAL_CHARS.has(s[i])) count++;
  }
  return count / s.length;
}

function countOccurrences(haystack: string, needle: string): number {
  if (!needle) return 0;
  let count = 0;
  let pos = 0;
  while ((pos = haystack.indexOf(needle, pos)) !== -1) {
    count++;
    pos += needle.length;
  }
  return count;
}

function tokenizeNgrams(cmd: string): string[] {
  const lower = (cmd || '').toLowerCase();
  const rawTokens = lower.match(/\b\w+\b|[-/\\:.]+/g) || [];
  const result: string[] = [...rawTokens];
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
 * Computes top-k right singular vectors V (shape: [vocabSize, k]) of a sparse TF-IDF document
 * matrix via deterministic deflated power iteration on the Gram covariance matrix A^T * A.
 * Matches TruncatedSVD(n_components=k, random_state=42) without external linear-algebra deps.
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
    // Deterministic unit initial vector
    let v = new Array<number>(vocabSize).fill(0).map(() => rng() * 2 - 1);
    const orthogonalize = (vec: number[]) => {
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
      // w = A^T * (A * v) without materializing the dense Gram matrix
      const w = new Array<number>(vocabSize).fill(0);
      for (let d = 0; d < docs.length; d++) {
        const sparse = docs[d];
        let dot = 0;
        for (let j = 0; j < sparse.length; j++) {
          dot += sparse[j][1] * v[sparse[j][0]];
        }
        if (dot === 0) continue;
        for (let j = 0; j < sparse.length; j++) {
          w[sparse[j][0]] += sparse[j][1] * dot;
        }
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

export function countInlineSubshellExecHits(commandLine: string): number {
  const lowerCmd = (commandLine || '').toLowerCase();
  let hits = 0;
  for (const pat of INLINE_SUBSHELL_EXEC_PATTERNS) {
    hits += countOccurrences(lowerCmd, pat);
  }
  // Backtick command substitution pairs (e.g. `id`)
  const backticks = countOccurrences(lowerCmd, '`');
  if (backticks >= 2) {
    hits += Math.floor(backticks / 2);
  }
  return hits;
}

interface HistoryEntry {
  entropy: number;
  cmd_length: number;
  priv_transition: number;
  elevated_priv: number;
  token_hits: number;
  touched_sensitive: number;
  pair_rarity: number;
  lineage_anomaly_score: number;
  remote_or_untrusted_path_density: number;
  inline_scriptlet_protocol_density: number;
  inline_subshell_exec_density: number;
  process_name: string;
  is_recon: number;
  timestamp_ms: number;
}

export interface FeatureExtractorOptions {
  windowSize?: number;
  includeReconAblation?: boolean;
}

export class TelemetryFeatureExtractor {
  public windowSize: number;
  public includeReconAblation: boolean;
  public baselineParentChildCounts: Map<string, number> = new Map();
  public baselineProcessCounts: Map<string, number> = new Map();
  public totalBaselineEvents = 0;
  public isFitted = false;
  public isFrozen = false;
  public fitCallCount = 0;
  public featureNames: string[] = [];
  public nlpMethod: 'truncated_svd_power_iter' | 'seeded_random_projection' =
    'truncated_svd_power_iter';

  private vocab: string[] = [];
  private vocabIndex: Map<string, number> = new Map();
  private idfWeights: number[] = [];
  private projectionMatrix: number[][] = [];
  private nlpDim = 5;
  private readonly maxVocab = 250;

  constructor(windowSizeOrOptions: number | FeatureExtractorOptions = 3) {
    if (typeof windowSizeOrOptions === 'number') {
      this.windowSize = windowSizeOrOptions;
      this.includeReconAblation = false;
    } else {
      this.windowSize = windowSizeOrOptions.windowSize ?? 3;
      this.includeReconAblation = windowSizeOrOptions.includeReconAblation ?? false;
    }
  }

  public freeze(): this {
    this.isFrozen = true;
    return this;
  }

  public serializeState(): SerializedExtractorState {
    if (!this.isFitted) {
      throw new Error('Cannot serialize unfitted TelemetryFeatureExtractor.');
    }
    return {
      windowSize: this.windowSize,
      baselineParentChildCounts: Object.fromEntries(this.baselineParentChildCounts.entries()),
      baselineProcessCounts: Object.fromEntries(this.baselineProcessCounts.entries()),
      totalBaselineEvents: this.totalBaselineEvents,
      featureNames: [...this.featureNames],
      vocab: [...this.vocab],
      idfWeights: [...this.idfWeights],
      projectionMatrix: this.projectionMatrix.map((row) => [...row]),
      nlpDim: this.nlpDim,
      nlpMethod: this.nlpMethod,
      includeReconAblation: this.includeReconAblation,
    };
  }

  public static fromSerializedState(
    state: SerializedExtractorState,
    freeze = true
  ): TelemetryFeatureExtractor {
    const ext = new TelemetryFeatureExtractor({
      windowSize: state.windowSize,
      includeReconAblation: Boolean(state.includeReconAblation),
    });
    ext.baselineParentChildCounts = new Map(Object.entries(state.baselineParentChildCounts || {}));
    ext.baselineProcessCounts = new Map(Object.entries(state.baselineProcessCounts || {}));
    ext.totalBaselineEvents = state.totalBaselineEvents;
    ext.featureNames = [...(state.featureNames || [])];
    ext.vocab = [...(state.vocab || [])];
    ext.vocabIndex = new Map();
    ext.vocab.forEach((term, idx) => ext.vocabIndex.set(term, idx));
    ext.idfWeights = [...(state.idfWeights || [])];
    ext.projectionMatrix = (state.projectionMatrix || []).map((row) => [...row]);
    ext.nlpDim = state.nlpDim || 5;
    ext.nlpMethod = state.nlpMethod || 'truncated_svd_power_iter';
    ext.isFitted = true;
    if (freeze) ext.freeze();
    return ext;
  }

  public fit(benignEvents: TelemetryEvent[]): this {
    if (this.isFrozen) {
      throw new Error(
        'Zero-refit violation: cannot call fit() on a frozen TelemetryFeatureExtractor.'
      );
    }
    this.fitCallCount++;
    this.baselineParentChildCounts.clear();
    this.baselineProcessCounts.clear();
    this.totalBaselineEvents = benignEvents.length;

    const docFreq = new Map<string, number>();
    const totalFreq = new Map<string, number>();
    const tokenizedDocs: string[][] = [];

    for (const ev of benignEvents) {
      const pName = (ev.parent_process_name || 'unknown').toLowerCase();
      const cName = (ev.process_name || 'unknown').toLowerCase();
      const pair = `${pName}->${cName}`;
      this.baselineParentChildCounts.set(pair, (this.baselineParentChildCounts.get(pair) || 0) + 1);
      this.baselineProcessCounts.set(cName, (this.baselineProcessCounts.get(cName) || 0) + 1);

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

    // Build top-250 TF-IDF vocabulary & deterministic 5D TruncatedSVD basis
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

    // Build sparse L2-normalized TF-IDF matrix over benign docs for TruncatedSVD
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
      for (let i = 0; i < weighted.length; i++) {
        weighted[i][1] /= norm;
      }
      sparseDocs.push(weighted);
    }

    this.nlpMethod = 'truncated_svd_power_iter';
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
      if (idx !== undefined) {
        tf.set(idx, (tf.get(idx) || 0) + 1);
      }
    }
    if (tf.size === 0) return emb;

    // L2-normalized TF-IDF vector projected onto frozen TruncatedSVD basis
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

  private parseTimestampMs(tsStr: string): number {
    if (!tsStr) return 0;
    const ms = Date.parse(tsStr);
    return Number.isNaN(ms) ? 0 : ms;
  }

  private computeIsolatedFeatures(
    ev: TelemetryEvent,
    nlpEmb: number[],
    processTreeDepth: number
  ): Record<string, number> {
    const cmd = ev.command_line || '';
    const pName = (ev.parent_process_name || 'unknown').toLowerCase();
    const cName = (ev.process_name || 'unknown').toLowerCase();
    const pair = `${pName}->${cName}`;

    const procCount = this.baselineProcessCounts.get(cName) || 0;
    const pairCount = this.baselineParentChildCounts.get(pair) || 0;

    const lineageAnomalyScore = procCount > 0 ? 1.0 - pairCount / procCount : 1.0;
    const pairRarity =
      this.totalBaselineEvents > 0 ? 1.0 - pairCount / (this.totalBaselineEvents + 1) : 0.5;
    const procRarity =
      this.totalBaselineEvents > 0 ? 1.0 - procCount / (this.totalBaselineEvents + 1) : 0.5;

    const cmdLen = cmd.length;
    const entropy = shannonEntropy(cmd);
    const specRatio = specialCharRatio(cmd);

    const lowerCmd = cmd.toLowerCase();
    let tokenHits = 0;
    for (const t of SUSPICIOUS_TOKENS) {
      if (lowerCmd.includes(t)) tokenHits++;
    }
    const tokenCount = Math.max(1, lowerCmd.trim() ? lowerCmd.trim().split(/\s+/).length : 0);

    const fileTouches = (ev.file_touches || []).map((f) => String(f).toLowerCase());
    let pathUriHits = 0;
    for (const pat of UNTRUSTED_PATH_PATTERNS) {
      pathUriHits += countOccurrences(lowerCmd, pat);
      for (const ft of fileTouches) {
        if (ft.includes(pat)) pathUriHits++;
      }
    }
    const remoteOrUntrustedPathDensity = pathUriHits / Math.sqrt(tokenCount);

    let scriptletHits = 0;
    for (const tok of SCRIPTLET_PROTOCOL_TOKENS) {
      scriptletHits += countOccurrences(lowerCmd, tok);
    }
    const inlineScriptletProtocolDensity = scriptletHits / Math.sqrt(tokenCount);

    const inlineSubshellExecHits = countInlineSubshellExecHits(cmd);
    const inlineSubshellExecDensity = inlineSubshellExecHits / Math.sqrt(tokenCount);

    const osTypeStr = (ev.os_type || '').toLowerCase();
    const isWindows = osTypeStr === 'windows' ? 1.0 : 0.0;
    const isLinux = osTypeStr === 'linux' ? 1.0 : 0.0;

    const euid = ev.euid ?? 1000;
    const uid = ev.uid ?? 1000;
    const integrity = ev.integrity_level || 'Medium';

    const elevatedPriv = euid === 0 || integrity === 'High' || integrity === 'System' ? 1.0 : 0.0;
    const privTransition = euid !== uid && euid === 0 ? 1.0 : 0.0;
    const sudoInvoked = lowerCmd.includes('sudo') || cName === 'sudo' ? 1.0 : 0.0;

    let touchedSensitive = 0.0;
    for (const f of fileTouches) {
      if (
        SENSITIVE_FILES_LINUX.some((sf) => f.includes(sf)) ||
        SENSITIVE_FILES_WIN.some((sf) => f.includes(sf))
      ) {
        touchedSensitive = 1.0;
        break;
      }
    }

    const isKnownLolbin = KNOWN_LOLBINS.has(cName) ? 1.0 : 0.0;

    return {
      is_windows: isWindows,
      is_linux: isLinux,
      lineage_anomaly_score: lineageAnomalyScore,
      process_tree_depth: processTreeDepth,
      remote_or_untrusted_path_density: remoteOrUntrustedPathDensity,
      inline_scriptlet_protocol_density: inlineScriptletProtocolDensity,
      inline_subshell_exec_density: inlineSubshellExecDensity,
      pair_rarity: pairRarity,
      proc_rarity: procRarity,
      cmd_length: cmdLen,
      entropy,
      special_char_ratio: specRatio,
      token_hits: tokenHits,
      elevated_priv: elevatedPriv,
      priv_transition: privTransition,
      sudo_invoked: sudoInvoked,
      touched_sensitive: touchedSensitive,
      is_known_lolbin: isKnownLolbin,
      nlp_emb_0: nlpEmb[0],
      nlp_emb_1: nlpEmb[1],
      nlp_emb_2: nlpEmb[2],
      nlp_emb_3: nlpEmb[3],
      nlp_emb_4: nlpEmb[4],
    };
  }

  public transform(
    events: TelemetryEvent[],
    mode: 'window' | 'isolated' = 'window'
  ): { X: number[][]; featureNames: string[]; metadataList: EventMetadata[] } {
    if (!this.isFitted) {
      throw new Error('TelemetryFeatureExtractor must be fit on benign baseline before transform.');
    }

    const sessionHistories = new Map<string, HistoryEntry[]>();
    const sessionCmdHistories = new Map<string, string[]>();
    const sessionPidTrees = new Map<string, Map<number, number>>();

    const featureRows: Array<Record<string, number>> = [];
    const metadataList: EventMetadata[] = [];

    for (const ev of events) {
      const sessId = ev.session_id || 'default_sess';
      const cName = (ev.process_name || 'unknown').toLowerCase();
      const pid = ev.process_id || 0;
      const ppid = ev.parent_process_id || 0;

      if (!sessionPidTrees.has(sessId)) sessionPidTrees.set(sessId, new Map());
      const tree = sessionPidTrees.get(sessId)!;
      if (pid && ppid) tree.set(pid, ppid);

      let depth = 1;
      let curr = ppid;
      const visited = new Set<number>([pid]);
      while (tree.has(curr) && !visited.has(curr) && depth < 16) {
        visited.add(curr);
        curr = tree.get(curr)!;
        depth++;
      }

      const nlpEmb = this.computeNlpEmbedding(ev.command_line || '');
      const isoFeats = this.computeIsolatedFeatures(ev, nlpEmb, depth);
      const tsMs = this.parseTimestampMs(ev.timestamp || '');
      const isRecon = RECON_COMMANDS.has(cName) ? 1 : 0;

      if (!sessionHistories.has(sessId)) sessionHistories.set(sessId, []);
      if (!sessionCmdHistories.has(sessId)) sessionCmdHistories.set(sessId, []);

      const history = sessionHistories.get(sessId)!;
      const cmdHistory = sessionCmdHistories.get(sessId)!;
      const prevWindowCmds = [...cmdHistory];

      cmdHistory.push(ev.command_line || '');
      if (cmdHistory.length > this.windowSize) cmdHistory.shift();

      let row: Record<string, number>;

      if (mode === 'isolated') {
        row = { ...isoFeats };
        history.push({
          entropy: isoFeats.entropy,
          cmd_length: isoFeats.cmd_length,
          priv_transition: isoFeats.priv_transition,
          elevated_priv: isoFeats.elevated_priv,
          token_hits: isoFeats.token_hits,
          touched_sensitive: isoFeats.touched_sensitive,
          pair_rarity: isoFeats.pair_rarity,
          lineage_anomaly_score: isoFeats.lineage_anomaly_score,
          remote_or_untrusted_path_density: isoFeats.remote_or_untrusted_path_density,
          inline_scriptlet_protocol_density: isoFeats.inline_scriptlet_protocol_density,
          inline_subshell_exec_density: isoFeats.inline_subshell_exec_density,
          process_name: cName,
          is_recon: isRecon,
          timestamp_ms: tsMs,
        });
        if (history.length > this.windowSize) history.shift();
      } else {
        let entropyDelta = 0.0;
        let privEscalatedInWindow = 0.0;
        let tokenAcceleration = 0.0;
        let binaryChanged = 0.0;
        let interEventDeltaMs = 5000.0;
        let commandBurstFrequency = 0.2;

        if (history.length > 0) {
          const prev = history[history.length - 1];
          entropyDelta = isoFeats.entropy - prev.entropy;

          const hadUnprivilegedEarlier = history.some((h) => h.elevated_priv === 0.0);
          const currentElevated = isoFeats.elevated_priv === 1.0 || isoFeats.priv_transition === 1.0;
          privEscalatedInWindow = hadUnprivilegedEarlier && currentElevated ? 1.0 : 0.0;

          tokenAcceleration = isoFeats.token_hits - prev.token_hits;
          binaryChanged = cName !== prev.process_name ? 1.0 : 0.0;

          interEventDeltaMs =
            prev.timestamp_ms > 0 && tsMs > 0 ? Math.max(0.0, tsMs - prev.timestamp_ms) : 5000.0;
          commandBurstFrequency = 1000.0 / Math.max(interEventDeltaMs, 50.0);
        }

        history.push({
          entropy: isoFeats.entropy,
          cmd_length: isoFeats.cmd_length,
          priv_transition: isoFeats.priv_transition,
          elevated_priv: isoFeats.elevated_priv,
          token_hits: isoFeats.token_hits,
          touched_sensitive: isoFeats.touched_sensitive,
          pair_rarity: isoFeats.pair_rarity,
          lineage_anomaly_score: isoFeats.lineage_anomaly_score,
          remote_or_untrusted_path_density: isoFeats.remote_or_untrusted_path_density,
          inline_scriptlet_protocol_density: isoFeats.inline_scriptlet_protocol_density,
          inline_subshell_exec_density: isoFeats.inline_subshell_exec_density,
          process_name: cName,
          is_recon: isRecon,
          timestamp_ms: tsMs,
        });
        if (history.length > this.windowSize) history.shift();

        const windowLen = history.length;
        const avgEntropy = history.reduce((acc, h) => acc + h.entropy, 0) / windowLen;
        const maxEntropy = Math.max(...history.map((h) => h.entropy));
        const avgLen = history.reduce((acc, h) => acc + h.cmd_length, 0) / windowLen;
        const maxLen = Math.max(...history.map((h) => h.cmd_length));
        const maxPrivTransition = Math.max(...history.map((h) => h.priv_transition));
        const maxElevated = Math.max(...history.map((h) => h.elevated_priv));
        const cumulativeTokens = history.reduce((acc, h) => acc + h.token_hits, 0);
        const cumulativeSensitive = history.reduce((acc, h) => acc + h.touched_sensitive, 0);
        const maxPairRarity = Math.max(...history.map((h) => h.pair_rarity));
        const maxLineageAnomaly = Math.max(...history.map((h) => h.lineage_anomaly_score));
        const maxUntrustedDensity = Math.max(
          ...history.map((h) => h.remote_or_untrusted_path_density)
        );
        const cumUntrustedDensity = history.reduce(
          (acc, h) => acc + h.remote_or_untrusted_path_density,
          0
        );
        const maxScriptletDensity = Math.max(
          ...history.map((h) => h.inline_scriptlet_protocol_density)
        );
        const cumScriptletDensity = history.reduce(
          (acc, h) => acc + h.inline_scriptlet_protocol_density,
          0
        );
        const maxInlineExecDensity = Math.max(
          ...history.map((h) => h.inline_subshell_exec_density)
        );
        const cumInlineExecDensity = history.reduce(
          (acc, h) => acc + h.inline_subshell_exec_density,
          0
        );

        row = {
          ...isoFeats,
          win_avg_entropy: avgEntropy,
          win_max_entropy: maxEntropy,
          win_avg_length: avgLen,
          win_max_length: maxLen,
          win_max_priv_transition: maxPrivTransition,
          win_max_elevated: maxElevated,
          win_cumulative_tokens: cumulativeTokens,
          win_cumulative_sensitive: cumulativeSensitive,
          win_max_pair_rarity: maxPairRarity,
          win_max_lineage_anomaly: maxLineageAnomaly,
          win_max_untrusted_path_density: maxUntrustedDensity,
          win_cum_untrusted_path_density: cumUntrustedDensity,
          win_max_scriptlet_density: maxScriptletDensity,
          win_cum_scriptlet_density: cumScriptletDensity,
          win_max_inline_exec_density: maxInlineExecDensity,
          win_cum_inline_exec_density: cumInlineExecDensity,
          win_size_current: windowLen,
          entropy_delta: entropyDelta,
          priv_escalated_in_window: privEscalatedInWindow,
          token_acceleration: tokenAcceleration,
          binary_changed: binaryChanged,
          inter_event_delta_ms: interEventDeltaMs,
          command_burst_frequency: commandBurstFrequency,
        };

        if (this.includeReconAblation) {
          const uniqueRecon = new Set(
            history.filter((h) => h.is_recon === 1).map((h) => h.process_name)
          );
          row.win_recon_diversity = uniqueRecon.size;
        }
      }

      featureRows.push(row);
      metadataList.push({
        event_id: ev.event_id,
        timestamp: ev.timestamp,
        source: ev.source || 'unknown',
        source_provenance: ev.source_provenance || 'synthetic',
        os_type: ev.os_type,
        process_name: ev.process_name,
        parent_process_name: ev.parent_process_name || 'unknown',
        command_line: ev.command_line,
        cwd: ev.cwd || '',
        syscall: ev.syscall || 'execve',
        success: ev.success || 'yes',
        key: ev.key || '',
        session_id: sessId,
        label: ev.label || 'benign',
        tier: ev.tier || 0,
        technique: ev.technique || 'Unknown',
        mitre_technique_id: ev.mitre_technique_id || 'None',
        sliding_window_commands: prevWindowCmds,
        raw_event: ev.raw_event || '',
      });
    }

    const featureNames = featureRows.length > 0 ? Object.keys(featureRows[0]) : [];
    this.featureNames = featureNames;
    const X = featureRows.map((r) => featureNames.map((f) => r[f]));

    return { X, featureNames, metadataList };
  }
}
