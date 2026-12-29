/** Origin tag on every event, model, alert and report. Anything tagged otherwise is refused. */
export const PROVENANCE = 'REAL_AUDITD';
export type Provenance = typeof PROVENANCE;

export type DetectorId = 'iforest' | 'eif';

/** `session` = audit session, or parent process when no session is set. `host` = one flat stream. */
export type WindowScope = 'session' | 'host';

export type OperatingPoint = 'fpr_1pct' | 'fpr_0_5pct' | 'fpr_0_1pct' | 'default_0_50';

export const OPERATING_POINTS: readonly OperatingPoint[] = [
  'fpr_1pct',
  'fpr_0_5pct',
  'fpr_0_1pct',
  'default_0_50',
];

export const OPERATING_POINT_LABEL: Record<OperatingPoint, string> = {
  fpr_1pct: '1.0% FPR',
  fpr_0_5pct: '0.5% FPR',
  fpr_0_1pct: '0.1% FPR',
  default_0_50: 'default 0.50',
};

/** Which score raises an alert, and at which threshold. */
export interface Scoring {
  detector: DetectorId;
  operating_point: OperatingPoint;
}
export const DEFAULT_SCORING: Scoring = { detector: 'iforest', operating_point: 'fpr_1pct' };

/** One successful `execve`, reconstructed from its correlated auditd records. */
export interface AuditEvent {
  /** `<epoch>:<serial>`, the id `ausearch -a <serial>` understands. */
  event_id: string;
  timestamp: string;
  epoch: number;
  serial: number;
  host: string;
  session_id: string;
  pid: number;
  ppid: number;
  uid: number;
  euid: number;
  gid: number;
  binary: string;
  exe: string;
  parent_binary: string;
  argv: string[];
  command_line: string;
  cwd: string;
  file_paths: string[];
  source_provenance: Provenance;
}

/** One line of a session's history, as shown beside an alert. */
export type SessionStep = Pick<
  AuditEvent,
  | 'event_id'
  | 'timestamp'
  | 'pid'
  | 'ppid'
  | 'uid'
  | 'euid'
  | 'binary'
  | 'parent_binary'
  | 'command_line'
>;

export function toSessionStep(e: AuditEvent): SessionStep {
  const { event_id, timestamp, pid, ppid, uid, euid, binary, parent_binary, command_line } = e;
  return { event_id, timestamp, pid, ppid, uid, euid, binary, parent_binary, command_line };
}

export interface FeatureDeviation {
  feature: string;
  value: number;
  benign_mean: number;
  z_score: number;
  /** True when the feature never varied in benign training, so its z-score has no real scale. */
  constant_in_training: boolean;
}

export interface ScoredEvent {
  event: AuditEvent;
  scores: Record<DetectorId, number>;
  vector: number[];
  /** The events the window features were computed from, oldest first, ending with this one. */
  window: AuditEvent[];
  /** Commands that preceded this one inside its window, oldest first. */
  window_commands: string[];
  /** Names of the structural command-execution cues present in this command. */
  exec_cues: string[];
}

export interface OperatingThreshold {
  threshold: number;
  /** Share of calibration events at or above the threshold. */
  calibration_fpr: number;
  /** False when the calibration set is too small to measure the target rate. */
  resolvable: boolean;
}

export type ThresholdTable = Record<OperatingPoint, OperatingThreshold>;

export type TriageMode = 'offline' | 'llm';

export type TriageVerdict = 'Malicious' | 'Suspicious' | 'Likely Benign';

/** The only fields a triage engine ever receives. Built by `buildTriagePayload`. */
export interface TriagePayload {
  event_id: string;
  timestamp: string;
  host: string;
  session_id: string;
  pid: number;
  ppid: number;
  uid: number;
  euid: number;
  binary: string;
  parent_binary: string;
  command_line: string;
  cwd: string;
  file_paths: string[];
  window_commands: string[];
  exec_cues: string[];
  detector: DetectorId;
  anomaly_score: number;
  threshold: number;
  top_z_features: FeatureDeviation[];
}

export interface TriageResult {
  verdict: TriageVerdict;
  mitre_id: string;
  confidence: number;
  prompt_injection_flagged: boolean;
  summary: string;
  top_z_features: FeatureDeviation[];
  latency_ms: number;
  mode: TriageMode;
}

/** How a triage result was produced. Kept beside the strict schema, not inside it. */
export interface TriageTrace {
  requested_mode: TriageMode;
  engine: string;
  fallback_reason?: string;
  /** What the model said before the server-side guard ran. LLM mode only. */
  raw_llm_verdict?: string;
  guard_action?: string;
}

export interface TriageOutcome {
  result: TriageResult;
  trace: TriageTrace;
}

export interface SiemAlert {
  schema: 'lolbin_privesc_alert_v1';
  alert_id: string;
  emitted_at: string;
  /** Opens this alert in the dashboard. Absent when no server is involved, as in `cli:predict`. */
  console_url?: string;
  provenance: Provenance;
  model: { bundle: string; sha256: string; provenance: Provenance };
  host: string;
  session_id: string;
  detection: {
    detector: DetectorId;
    anomaly_score: number;
    threshold: number;
    operating_point: OperatingPoint;
    score_iforest: number;
    score_eif: number;
  };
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
    file_paths: string[];
    window_commands: string[];
    exec_cues: string[];
  };
  triage: TriageResult;
  triage_trace: TriageTrace;
  /** Advice for a person. Nothing in this system executes it. */
  recommended_action: { mode: 'human_in_the_loop'; steps: string[] };
}

export type WebhookStatus = 'sent' | 'failed' | 'disabled';

export interface DeliveryRecord {
  alert_id: string;
  at: string;
  ndjson: 'written' | 'failed';
  webhook: WebhookStatus;
  detail?: string;
}
