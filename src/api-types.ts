/** Shapes shared by the Express API and the web console. */
import type { ScoreSummary, FrozenBundle } from './core/bundle';
import type {
  AuditEvent,
  DeliveryRecord,
  DetectorId,
  FeatureDeviation,
  OperatingPoint,
  Provenance,
  SessionStep,
  SiemAlert,
  ThresholdTable,
  TriageOutcome,
  TriagePayload,
  WindowScope,
} from './core/types';
import type { WindowView } from './core/window';
import type { LiveMessage, LiveSettings, LiveStats } from './siem/pipeline';

export interface BundleInfo {
  name: string;
  provenance: Provenance;
  sha256: string;
  size_bytes: number;
  created_at: string;
  paradigm: string;
  training: FrozenBundle['training'];
  variants: Array<{ id: string; label: string; window: number; scope: WindowScope; features: number }>;
  features: Array<{ name: string; benign_mean: number; benign_std: number; constant: boolean }>;
  forests: Record<DetectorId, { trees: number; subsample: number; extension_level: number | null }>;
  thresholds: Record<DetectorId, ThresholdTable>;
  calibration_scores: Record<DetectorId, ScoreSummary>;
}

export interface ServerStatus {
  /** Null until `cli:train` has produced a model. */
  bundle: BundleInfo | null;
  llm: { configured: boolean; model: string };
  ingest_token_required: boolean;
  /** Where machines on another network send events (INGEST_HOST), or null to use this address. */
  sensors_url: string | null;
}

export interface StoredLog {
  id: string;
  name: string;
  provenance: Provenance;
  size_bytes: number;
  description: string;
}

export interface RunSummary {
  run_id: string;
  name: string;
  provenance: Provenance;
  bundle: { name: string; sha256: string };
  lines: number;
  unparsed_lines: number;
  failed_execs: number;
  events: number;
  /** Events the frozen model was fitted or calibrated on. Their scores say nothing about detection. */
  seen_in_training: number;
  first_event: string;
  last_event: string;
  thresholds: Record<DetectorId, ThresholdTable>;
  flagged: Record<DetectorId, Record<OperatingPoint, number>>;
  histogram: Record<DetectorId, number[]>;
}

/** Score histograms cover 0.30 to 0.90 in steps of 0.02; the end bins collect the rest. */
export const HISTOGRAM = { from: 0.3, step: 0.02, bins: 30 } as const;

export interface EventRow {
  index: number;
  event_id: string;
  timestamp: string;
  session_id: string;
  uid: number;
  euid: number;
  binary: string;
  parent_binary: string;
  command_line: string;
  scores: Record<DetectorId, number>;
  /** Scores without the commands before it. */
  scores_alone: Record<DetectorId, number>;
  /** Programs in the 3-command window, oldest first, ending with this one. */
  window_binaries: string[];
  seen_in_training: boolean;
}

export interface EventPage {
  total: number;
  /** Flagged commands in the whole log that would have stayed below the threshold on their own. */
  caught_by_window: number;
  rows: EventRow[];
}

export interface EventDetail {
  row: EventRow;
  event: AuditEvent;
  window: WindowView;
  exec_cues: string[];
  /** Every model feature, most unusual first. */
  z_scores: FeatureDeviation[];
  /** Commands from the same session, oldest first, ending with this one. */
  session: SessionStep[];
}

export interface TriageResponse extends TriageOutcome {
  /** Exactly what the explainer was given, so leakage can be checked by eye. */
  payload: TriagePayload;
}

export interface ReplayStatus {
  running: boolean;
  log: string | null;
  sent: number;
  total: number;
  speed: number;
  error?: string;
}

export interface WebhookInfo {
  url: string;
  allow_private: boolean;
  auth_header_set: boolean;
}

export interface LiveSnapshot {
  type: 'snapshot';
  recent: Array<{ alert: SiemAlert; window: WindowView; delivery?: DeliveryRecord }>;
  stats: LiveStats;
  settings: LiveSettings;
  replay: ReplayStatus;
  webhook: WebhookInfo;
}

export type StreamMessage =
  | LiveMessage
  | LiveSnapshot
  | { type: 'replay'; replay: ReplayStatus }
  | { type: 'webhook'; webhook: WebhookInfo };

export interface WazuhFile {
  name: string;
  content: string;
}
