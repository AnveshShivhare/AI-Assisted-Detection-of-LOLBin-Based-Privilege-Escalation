import crypto from 'node:crypto';
import type { FrozenDetector } from '../core/bundle';
import type {
  DetectorId,
  OperatingPoint,
  ScoredEvent,
  SiemAlert,
  TriageMode,
  TriageVerdict,
} from '../core/types';
import { buildTriagePayload, triage } from '../triage';

const NEXT_STEPS: Record<TriageVerdict, string[]> = {
  Malicious: [
    'Confirm with the account owner whether this command was expected.',
    'Review the full session with ausearch before changing anything on the host.',
    'If it is unauthorised, isolate the host and rotate credentials through your normal process.',
  ],
  Suspicious: [
    'Check the earlier commands in this session for a reason.',
    'Look for the same command on other hosts and dates.',
  ],
  'Likely Benign': ['Close after a quick check, and note why, so the baseline can be reviewed.'],
};

/** Triage one flagged event and wrap it as a `lolbin_privesc_alert_v1` record. */
export async function createAlert(
  detector: FrozenDetector,
  scored: ScoredEvent,
  options: {
    detectorId: DetectorId;
    operatingPoint: OperatingPoint;
    triageMode: TriageMode;
    /** Address of the dashboard, for the link back from the SIEM. */
    consoleUrl?: string;
  }
): Promise<SiemAlert> {
  const { detectorId, operatingPoint } = options;
  const { threshold } = detector.model().thresholds[detectorId][operatingPoint];
  const payload = buildTriagePayload(detector, scored, detectorId, threshold);
  const outcome = await triage(payload, options.triageMode);
  const { event } = scored;
  const alert_id = crypto.randomUUID();
  return {
    schema: 'lolbin_privesc_alert_v1',
    alert_id,
    emitted_at: new Date().toISOString(),
    ...(options.consoleUrl && { console_url: `${options.consoleUrl}/#alert/${alert_id}` }),
    provenance: event.source_provenance,
    model: {
      bundle: detector.name,
      sha256: detector.bundle.sha256,
      provenance: detector.bundle.provenance,
    },
    host: event.host,
    session_id: event.session_id,
    detection: {
      detector: detectorId,
      // Taken from the detector's own output, never from the triage result.
      anomaly_score: payload.anomaly_score,
      threshold: payload.threshold,
      operating_point: operatingPoint,
      score_iforest: Number(scored.scores.iforest.toFixed(4)),
      score_eif: Number(scored.scores.eif.toFixed(4)),
    },
    event: {
      event_id: event.event_id,
      timestamp: event.timestamp,
      pid: event.pid,
      ppid: event.ppid,
      uid: event.uid,
      euid: event.euid,
      binary: event.binary,
      parent_binary: event.parent_binary,
      command_line: event.command_line,
      cwd: event.cwd,
      file_paths: event.file_paths,
      window_commands: scored.window_commands,
      exec_cues: scored.exec_cues,
    },
    triage: outcome.result,
    triage_trace: outcome.trace,
    recommended_action: { mode: 'human_in_the_loop', steps: NEXT_STEPS[outcome.result.verdict] },
  };
}
