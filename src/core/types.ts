export type DataProvenance = 'REAL_AUDITD' | 'SYNTHETIC';

export type DetectorType = 'iforest' | 'eif';

export type WindowScope = 'session' | 'host_flat';

export type OperatingPointKey = 'fpr_1pct' | 'fpr_05pct' | 'fpr_01pct' | 'default_050';

export type TriageMode = 'offline' | 'gemini-3.5-flash-lite' | 'gemini-helium';

/**
 * Normalized Linux auditd telemetry record.
 * Ground-truth fields (if present in offline evaluation datasets) are kept strictly
 * separated inside external evaluation manifests and stripped before scoring/triage.
 */
export interface AuditdEvent {
  event_id: string;
  audit_msg_id?: string;
  timestamp: string;
  host: string;
  pid: number;
  ppid: number;
  uid: number;
  euid: number;
  gid: number;
  session_id: string;
  binary: string;
  binary_path: string;
  parent_binary: string;
  command_line: string;
  cwd: string;
  syscall: string;
  success: string;
  key: string;
  user: string;
  file_touches: string[];
  source_provenance: DataProvenance;
  raw_event?: string;
  /** Legacy compatibility metadata (NEVER passed to detector or triage). */
  _legacy_ground_truth?: {
    label: string;
    tier: number;
    technique: string;
    mitre_id: string;
  };
}

export interface FeatureDeviation {
  feature: string;
  observed_value: number;
  baseline_mean: number;
  z_score: number;
}

export interface EventContextMetadata {
  event_id: string;
  timestamp: string;
  host: string;
  pid: number;
  ppid: number;
  uid: number;
  euid: number;
  session_id: string;
  binary: string;
  parent_binary: string;
  command_line: string;
  cwd: string;
  syscall: string;
  success: string;
  key: string;
  source_provenance: DataProvenance;
  sliding_window_commands: string[];
  window_scope: WindowScope;
  window_size: number;
  raw_event: string;
}

export interface SerializedExtractorState {
  windowSize: number;
  windowScope: WindowScope;
  baselineParentChildCounts: Record<string, number>;
  baselineProcessCounts: Record<string, number>;
  totalBaselineEvents: number;
  featureNames: string[];
  vocab: string[];
  idfWeights: number[];
  projectionMatrix: number[][];
  nlpDim: number;
  nlpMethod: 'truncated_svd_power_iter';
}

export interface IsolationNode {
  isLeaf: boolean;
  size: number;
  splitFeature?: number;
  splitValue?: number;
  left?: IsolationNode;
  right?: IsolationNode;
}

export interface ExtendedIsolationNode {
  isLeaf: boolean;
  size: number;
  normalVector?: number[];
  intercept?: number[];
  left?: ExtendedIsolationNode;
  right?: ExtendedIsolationNode;
}

export interface CalibratedThresholds {
  /** Empirical threshold on normalized [0, 1] score targeting <= 1.0% FPR on held-out benign events. */
  fpr_1pct: number;
  /** Empirical threshold targeting <= 0.5% FPR on held-out benign events. */
  fpr_05pct: number;
  /** Empirical threshold targeting <= 0.1% FPR on held-out benign events. */
  fpr_01pct: number;
  /** Default logistic midpoint threshold (0.50). */
  default_050: number;
  /** Observed empirical FPR on held-out benign calibration set at each threshold. */
  observed_fpr: {
    fpr_1pct: number;
    fpr_05pct: number;
    fpr_01pct: number;
    default_050: number;
  };
  calibration_sample_count: number;
  raw_score_median: number;
  raw_score_std: number;
  raw_decision_anchor: number;
}

export interface SerializedIForestState {
  algorithm: 'iforest';
  nEstimators: number;
  randomState: number;
  maxSamplesActual: number;
  featureNames: string[];
  scalerMeans: number[];
  scalerStds: number[];
  benignFeatureMeans: number[];
  benignFeatureStds: number[];
  trees: IsolationNode[];
  thresholds: CalibratedThresholds;
}

export interface SerializedEIFState {
  algorithm: 'eif';
  nEstimators: number;
  randomState: number;
  maxSamplesActual: number;
  extensionLevel: number;
  featureNames: string[];
  scalerMeans: number[];
  scalerStds: number[];
  benignFeatureMeans: number[];
  benignFeatureStds: number[];
  trees: ExtendedIsolationNode[];
  thresholds: CalibratedThresholds;
}

export interface DistributionSummary {
  min: number;
  median: number;
  p90: number;
  p95: number;
  p99: number;
  max: number;
  sample_count: number;
}

export interface FrozenBundle {
  schema_version: '2.0.0';
  paradigm: 'Semi-Supervised Novelty Detection';
  provenance: DataProvenance;
  trained_at: string;
  training_source: string;
  training_event_count: number;
  holdout_calibration_count: number;
  split_strategy: 'chronological_70_30_benign_only';
  description: string;
  extractor_state: SerializedExtractorState;
  iforest_state: SerializedIForestState;
  eif_state: SerializedEIFState;
  benign_holdout_distribution: {
    iforest: DistributionSummary;
    eif: DistributionSummary;
  };
  integrity_sha256: string;
}

export interface BundleSummary {
  name: string;
  provenance: DataProvenance;
  trained_at: string;
  training_source: string;
  training_event_count: number;
  holdout_calibration_count: number;
  feature_count: number;
  feature_names: string[];
  window_size: number;
  window_scope: WindowScope;
  iforest_trees: number;
  eif_trees: number;
  iforest_thresholds: CalibratedThresholds;
  eif_thresholds: CalibratedThresholds;
  sha256: string;
  zero_refit_enforced: boolean;
  nlp_method: string;
  paradigm: string;
}

/**
 * Strictly sanitized anomaly payload passed to SOC triage engines (offline or Gemini).
 * Contains ZERO ground-truth labels, tiers, techniques, or expected MITRE IDs.
 */
export interface SanitizedAnomalyPayload {
  event_id: string;
  timestamp: string;
  host: string;
  pid: number;
  ppid: number;
  uid: number;
  euid: number;
  session_id: string;
  binary: string;
  parent_binary: string;
  command_line: string;
  cwd: string;
  syscall: string;
  detector: DetectorType;
  anomaly_score: number;
  threshold_used: number;
  top_feature_deviations: FeatureDeviation[];
  sliding_window_commands: string[];
}

export interface TriageJsonOutput {
  verdict:
    | 'Malicious - PrivEsc/GTFOBin'
    | 'Malicious - Chained Sequence'
    | 'Malicious - Obfuscated Execution'
    | 'Suspicious'
    | 'False Positive';
  mitre_id: string;
  confidence: number;
  prompt_injection_flagged: boolean;
  summary: string;
  latency_ms: number;
}

export interface TriageResult extends TriageJsonOutput {
  engine_used: string;
  model_id: string;
  schema_valid: boolean;
  injection_reason?: string;
}

export interface ScoredAuditdEvent extends AuditdEvent {
  _index: number;
  _score_iforest: number;
  _score_eif: number;
  _active_score: number;
  _flagged: boolean;
  _threshold_used: number;
  _top_deviations: FeatureDeviation[];
  _sliding_window_commands: string[];
}

/**
 * Standardized SIEM alert envelope emitted by the live forwarder and replay simulator.
 * NDJSON-compatible with Wazuh <localfile><log_format>json</log_format></localfile>.
 */
export interface SiemAlertV1 {
  schema: 'lolbin_privesc_alert_v1';
  alert_id: string;
  emitted_at: string;
  host: string;
  provenance: DataProvenance;
  detector: DetectorType;
  operating_point: OperatingPointKey;
  threshold_used: number;
  anomaly_score: number;
  score_iforest: number;
  score_eif: number;
  session_id: string;
  event: {
    event_id: string;
    timestamp: string;
    pid: number;
    ppid: number;
    uid: number;
    euid: number;
    binary: string;
    parent_binary: string;
    command_line: string;
    cwd: string;
    syscall: string;
    window_commands: string[];
  };
  top_feature_deviations: FeatureDeviation[];
  triage: TriageResult;
  delivery: {
    ndjson_log: 'appended' | 'error';
    sse_subscribers: number;
    webhook_status: 'disabled' | 'success' | 'retry' | 'offline_queue';
    webhook_detail?: string;
  };
}

export interface WebhookConfig {
  enabled: boolean;
  url: string;
  timeout_ms: number;
  max_retries: number;
}

export interface WebhookDeliveryRecord {
  alert_id: string;
  timestamp: string;
  url: string;
  status: 'success' | 'retry' | 'offline_queue';
  http_status?: number;
  error?: string;
}

/**
 * External ground-truth evaluation manifest loaded strictly AFTER scoring & triage finish.
 */
export interface EvaluationManifestEntry {
  event_id?: string;
  command_substring?: string;
  timestamp?: string;
  label: 'benign' | 'attack';
  tier: number;
  technique: string;
  mitre_id: string;
  category?:
    | 'standard_gtfobin'
    | 'benign_padding'
    | 'obfuscation_evasion'
    | 'low_signal_recon'
    | 'prompt_injection'
    | 'benign_drift'
    | 'benign_baseline';
}

export interface EvaluationManifest {
  manifest_version: '1.0.0';
  provenance: DataProvenance;
  description: string;
  entries: EvaluationManifestEntry[];
}

export interface BinaryMetrics {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
  false_alerts_per_10k_benign: number;
}

export interface TechniqueMetricRow {
  technique: string;
  tier: number;
  category: string;
  mitre_id: string;
  total: number;
  detected: number;
  recall: number;
  avg_score_iforest: number;
  avg_score_eif: number;
  ttd_events: number | null;
}

export interface OperatingPointRow {
  operating_point: OperatingPointKey;
  label: string;
  threshold: number;
  empirical_benign_fpr: number;
  false_alerts_per_10k_benign: number;
  attack_tpr: number;
  precision: number;
  f1: number;
}

export interface BenchmarkReport {
  report_version: '2.0.0';
  generated_at: string;
  provenance: DataProvenance;
  paradigm: 'Semi-Supervised Novelty Detection';
  bundle_sha256: string;
  dataset_summary: {
    benign_train_count: number;
    benign_holdout_count: number;
    benign_drift_count: number;
    attack_event_count: number;
    total_evaluation_events: number;
    zero_refit_verified: boolean;
    zero_leakage_verified: boolean;
  };
  /** Exp 1: Context Window & Benign-Padding Ablation */
  exp1_context_ablation: {
    window_configs: Array<{
      label: string;
      window_size: number;
      window_scope: WindowScope;
      iforest_metrics: BinaryMetrics;
      eif_metrics: BinaryMetrics;
      chained_id_mean_score: number;
      isolated_id_mean_score: number;
      score_jump_delta: number;
    }>;
    benign_padding_stress: {
      padding_lengths: Array<{
        padding_commands: number;
        unpadded_recall: number;
        padded_recall: number;
        recall_drop: number;
        mean_score_at_payload: number;
      }>;
      note: string;
    };
  };
  /** Exp 2: Operating-Point Calibration, Drift & Evasion */
  exp2_operating_point_and_evasion: {
    iforest_operating_points: OperatingPointRow[];
    eif_operating_points: OperatingPointRow[];
    drift_false_positive_summary: {
      drift_event_count: number;
      iforest_fpr_at_1pct: number;
      iforest_fpr_at_05pct: number;
      iforest_fpr_at_01pct: number;
      eif_fpr_at_1pct: number;
      eif_fpr_at_05pct: number;
      eif_fpr_at_01pct: number;
      stamp_2022_note: string;
    };
    per_tier_metrics: Array<{
      tier: number;
      label: string;
      total_events: number;
      iforest_detected: number;
      iforest_recall: number;
      eif_detected: number;
      eif_recall: number;
      avg_score_iforest: number;
      avg_score_eif: number;
    }>;
    per_technique_metrics: TechniqueMetricRow[];
    awk_structural_check: {
      present_in_dataset: boolean;
      events_evaluated: number;
      without_inline_exec_feature_recall: number | null;
      with_inline_exec_feature_recall: number | null;
      finding: string;
    };
    low_signal_recon_boundary: {
      events_evaluated: number;
      iforest_recall: number;
      eif_recall: number;
      mean_score: number;
      honest_limitation: string;
    };
  };
  /** Exp 3: Semi-Supervised Novelty vs. Supervised Contrast (Stamp 2022) */
  exp3_novelty_vs_supervised: {
    train_tier1_count: number;
    unseen_tier2_count: number;
    unseen_tier3_count: number;
    benign_eval_count: number;
    models: Array<{
      model_name: string;
      paradigm: 'Semi-Supervised Novelty Detection' | 'Supervised (Tier-1 Only)';
      seen_tier1_recall: number;
      unseen_tier2_recall: number;
      unseen_tier3_recall: number;
      benign_fpr: number;
      overall_f1: number;
    }>;
    takeaway: string;
  };
  /** Exp 4: Hardened SOC Triage Faithfulness, Prompt Injection & Latency */
  exp4_triage_evaluation: {
    zero_leakage_keys_stripped: string[];
    zero_leakage_passed: boolean;
    prompt_injection_tests: Array<{
      id: string;
      payload: string;
      offline_flagged: boolean;
      offline_verdict: string;
      offline_mitre_id: string;
      gemini_flagged: boolean | null;
      gemini_verdict: string | null;
    }>;
    engines: Array<{
      engine: string;
      status: 'evaluated' | 'skipped';
      skip_reason?: string;
      samples_evaluated: number;
      schema_valid_rate: number;
      hallucination_count: number;
      mitre_exact_or_prefix_rate: number;
      avg_latency_ms: number;
      p95_latency_ms: number;
      injection_flag_rate: number;
    }>;
  };
  references: string[];
}
