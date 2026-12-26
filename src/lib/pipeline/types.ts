export type DataProvenance = 'REAL_AUDITD' | 'SYNTHETIC';

export interface TelemetryEvent {
  event_id: string;
  audit_msg_id?: string;
  sysmon_event_id?: number;
  timestamp: string;
  source: string;
  source_provenance: string;
  os_type: string;
  host: string;
  session_id: string;
  process_name: string;
  process_path: string;
  process_id: number;
  parent_process_name: string;
  parent_process_path: string;
  parent_process_id: number;
  command_line: string;
  cwd: string;
  syscall: string;
  success: string;
  key: string;
  user: string;
  uid: number;
  gid: number;
  euid: number;
  integrity_level: string;
  file_touches: string[];
  label: string;
  tier: number;
  technique: string;
  mitre_technique_id: string;
  raw_event: string;
}

export interface FeatureDeviation {
  feature: string;
  observed_value: number;
  baseline_mean: number;
  z_score: number;
}

export interface EventMetadata {
  event_id: string;
  timestamp: string;
  source: string;
  source_provenance: string;
  os_type: string;
  process_name: string;
  parent_process_name: string;
  command_line: string;
  cwd: string;
  syscall: string;
  success: string;
  key: string;
  session_id: string;
  label: string;
  tier: number;
  technique: string;
  mitre_technique_id: string;
  sliding_window_commands: string[];
  raw_event: string;
}

export interface ScoredEvent extends TelemetryEvent {
  _index: number;
  _computed_score: number;
  _flagged: boolean;
  _top_deviations: FeatureDeviation[];
  _sliding_window_commands: string[];
}

export interface AnomalyPayload {
  event_id: string;
  timestamp: string;
  os_type: string;
  process_name: string;
  parent_process_name: string;
  command_line: string;
  session_id: string;
  anomaly_score: number;
  flagged_by_engine: string;
  top_feature_deviations: FeatureDeviation[];
  sliding_window_commands: string[];
}

export interface SOCExplanation {
  verdict: string;
  attributed_technique: string;
  mitre_id: string;
  confidence_score: number;
  plain_english_explanation: string;
  engine_used?: string;
}

export type ExecutionChainMode = 'window' | 'session';

export interface ExecutionChainItem {
  index: number;
  rel_pos: number;
  is_target: boolean;
  event: ScoredEvent;
  session_step: number;
  session_total: number;
}

export interface ExecutionChainSummary {
  length: number;
  target_score: number;
  score_delta: number;
  min_score: number;
  max_score: number;
  has_priv_escalation: boolean;
  session_id: string;
  scores: number[];
}

export interface PipelineModelInfo {
  n_estimators: number;
  contamination: number;
  window_size: number;
  benign_training_events: number;
  feature_count: number;
  provenance: DataProvenance;
  bundle_name: string;
  bundle_sha256: string;
  trained_at: string;
  nlp_method: string;
  zero_refit_enforced: boolean;
}

export interface BundleListItem {
  name: string;
  provenance: DataProvenance;
  trained_at: string;
  benign_training_events: number;
  feature_count: number;
  window_size: number;
  sha256_short: string;
}

export interface SourcesResponse {
  available_logs: string[];
  available_json: string[];
  available_bundles: BundleListItem[];
  active_bundle: string;
  model_info: PipelineModelInfo;
  server_llm_providers: {
    openai: boolean;
    groq: boolean;
    anthropic: boolean;
  };
}

export interface ScoreResponse {
  provenance: string;
  dataset_provenance: DataProvenance | 'UPLOADED';
  model_info: PipelineModelInfo;
  events: ScoredEvent[];
  stats: {
    total_events: number;
    flagged_count: number;
    normal_count: number;
    peak_score: number;
    highest_anomaly_index: number;
  };
}

export interface SerializedExtractorState {
  windowSize: number;
  baselineParentChildCounts: Record<string, number>;
  baselineProcessCounts: Record<string, number>;
  totalBaselineEvents: number;
  featureNames: string[];
  vocab: string[];
  idfWeights: number[];
  projectionMatrix: number[][];
  nlpDim: number;
  nlpMethod: 'truncated_svd_power_iter' | 'seeded_random_projection';
  includeReconAblation: boolean;
}

export interface IsolationNode {
  isLeaf: boolean;
  size: number;
  splitFeature?: number;
  splitValue?: number;
  left?: IsolationNode;
  right?: IsolationNode;
}

export interface SerializedDetectorState {
  contamination: number;
  nEstimators: number;
  randomState: number;
  featureNames: string[];
  benignFeatureMeans: number[];
  benignFeatureStds: number[];
  osThresholds: Record<string, number>;
  osScoreStds: Record<string, number>;
  globalThreshold: number;
  scalerMeans: number[];
  scalerStds: number[];
  trees: IsolationNode[];
  maxSamplesActual: number;
}

export interface FrozenModelBundle {
  schema_version: '1.0.0';
  provenance: DataProvenance;
  trained_at: string;
  training_source: string;
  training_event_count: number;
  holdout_event_count: number;
  os_scope: 'linux_only' | 'mixed';
  description: string;
  extractor_state: SerializedExtractorState;
  detector_state: SerializedDetectorState;
  benign_train_distribution: {
    min: number;
    median: number;
    p90: number;
    p95: number;
    p99: number;
    max: number;
    fpr_at_050: number;
  };
  integrity_sha256: string;
}

export interface ManifestEntry {
  file: string;
  tier: 'benign' | 'tier1' | 'tier2' | 'tier3' | 'recon_stress';
  technique: string;
  mitre_id: string;
  description?: string;
  start_epoch?: number;
  end_epoch?: number;
  is_attack: boolean;
  contains_isolated_probe?: string;
}

export interface EvaluationManifest {
  manifest_version: '1.0.0';
  provenance: DataProvenance;
  created_at: string;
  notes?: string;
  entries: ManifestEntry[];
}

export interface BenignDistributionStats {
  count: number;
  min: number;
  median: number;
  p90: number;
  p95: number;
  p99: number;
  max: number;
  pct_under_020: number;
  fpr_at_050: number;
  fpr_at_threshold: number;
}

export interface WindowComparisonRow {
  Mode: string;
  Precision: string;
  Recall: string;
  'F1-Score': string;
  FPR: string;
  'Latency/Ev (ms)': string;
}

export interface WindowAblationRow {
  'Window Size': string;
  Precision: string;
  Recall: string;
  'F1-Score': string;
  FPR: string;
  'Latency/Ev (ms)': string;
  'Operational Trade-off': string;
}

export interface TierMetricRow {
  'Attack Evaluation Tier': string;
  'Attack Events': number;
  'Benign Test (Fold)': number;
  Precision: string;
  Recall: string;
  'F1-Score': string;
  'Tier FPR': string;
  'Mean TTD (cmds)'?: string;
  'Mean TTD (sec)'?: string;
}

export interface TechniqueMetricRow {
  Technique: string;
  Tier: string;
  'MITRE ID': string;
  Events: number;
  Flagged: number;
  Recall: string;
  'Peak Score': string;
  'Mean Score': string;
  Status: 'Caught' | 'Partial' | 'Missed';
}

export interface SupervisedComparisonRow {
  'Model Architecture': string;
  Precision: string;
  Recall: string;
  'F1-Score': string;
  FPR: string;
  'Evaluation Scope': string;
}

export interface AttributionSampleRow {
  Process: string;
  'Command Sample': string;
  'Ground Truth Technique': string;
  'LLM Verdict': string;
  'Attributed Technique': string;
  'MITRE ID': string;
  Confidence: string;
}

export interface ContextAmplificationResult {
  probe_command: string;
  isolated_median_score: number;
  in_chain_peak_score: number;
  delta: number;
  note: string;
}

export interface EvaluationReport {
  schema_version: '1.0.0';
  provenance: DataProvenance;
  evaluated_at: string;
  bundle_name: string;
  bundle_sha256: string;
  threshold: number;
  zero_refit_verified: boolean;
  label_leakage_audit: {
    stripped_fields: string[];
    leaked_keys_detected: number;
    passed: boolean;
  };
  heldout_benign_distribution: BenignDistributionStats;
  experiment1_isolated_vs_window: WindowComparisonRow[];
  experiment1b_window_size_ablation: WindowAblationRow[];
  context_amplification_check?: ContextAmplificationResult | null;
  experiment2_tiers: TierMetricRow[];
  experiment2_techniques: TechniqueMetricRow[];
  experiment2b_chained_sequence_highlight?: Array<Record<string, string | number>>;
  experiment2c_per_binary_discrimination?: Array<Record<string, string | number>>;
  experiment3_supervised_comparison: SupervisedComparisonRow[];
  experiment4_llm_attribution_sample: AttributionSampleRow[];
  honest_limitations: {
    technique_misses: Array<{
      technique: string;
      tier: string;
      peak_score: number;
      diagnosis: string;
    }>;
    recon_stress_summary?: {
      events: number;
      flagged: number;
      peak_score: number;
      baseline_note: string;
      recon_ablation_recall?: string;
      recon_ablation_benign_fpr?: string;
    } | null;
  };
}
