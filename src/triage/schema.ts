import type { FrozenDetector } from '../core/bundle';
import type { DetectorId, ScoredEvent, TriagePayload, TriageVerdict } from '../core/types';

export const VERDICTS: readonly TriageVerdict[] = ['Malicious', 'Suspicious', 'Likely Benign'];

/** ATT&CK techniques this Linux module can legitimately cite. Anything else is a hallucination. */
export const ATTACK_CATALOG: Readonly<Record<string, string>> = {
  T1003: 'OS Credential Dumping',
  'T1003.008': '/etc/passwd and /etc/shadow',
  T1027: 'Obfuscated Files or Information',
  'T1027.010': 'Command Obfuscation',
  T1033: 'System Owner/User Discovery',
  T1048: 'Exfiltration Over Alternative Protocol',
  T1053: 'Scheduled Task/Job',
  'T1053.003': 'Cron',
  T1059: 'Command and Scripting Interpreter',
  'T1059.004': 'Unix Shell',
  'T1059.006': 'Python',
  T1068: 'Exploitation for Privilege Escalation',
  T1069: 'Permission Groups Discovery',
  T1070: 'Indicator Removal',
  T1078: 'Valid Accounts',
  T1082: 'System Information Discovery',
  T1083: 'File and Directory Discovery',
  T1087: 'Account Discovery',
  'T1087.001': 'Local Account',
  T1098: 'Account Manipulation',
  T1105: 'Ingress Tool Transfer',
  T1140: 'Deobfuscate/Decode Files or Information',
  'T1222.002': 'Linux and Mac File and Directory Permissions Modification',
  T1546: 'Event Triggered Execution',
  T1548: 'Abuse Elevation Control Mechanism',
  'T1548.001': 'Setuid and Setgid',
  'T1548.003': 'Sudo and Sudo Caching',
  'T1574.006': 'Dynamic Linker Hijacking',
};

/** Every key a triage engine may see. Tests and `cli:evaluate` compare payloads against this. */
export const PAYLOAD_KEYS: ReadonlyArray<keyof TriagePayload> = [
  'event_id',
  'timestamp',
  'host',
  'session_id',
  'pid',
  'ppid',
  'uid',
  'euid',
  'binary',
  'parent_binary',
  'command_line',
  'cwd',
  'file_paths',
  'window_commands',
  'exec_cues',
  'detector',
  'anomaly_score',
  'threshold',
  'top_z_features',
];

/**
 * Builds a triage payload field by field from observed telemetry. Nothing is spread or copied
 * wholesale, so a ground-truth field attached to an event has no way through.
 */
export function buildTriagePayload(
  detector: FrozenDetector,
  scored: ScoredEvent,
  detectorId: DetectorId,
  threshold: number
): TriagePayload {
  const { event } = scored;
  return {
    event_id: event.event_id,
    timestamp: event.timestamp,
    host: event.host,
    session_id: event.session_id,
    pid: event.pid,
    ppid: event.ppid,
    uid: event.uid,
    euid: event.euid,
    binary: event.binary,
    parent_binary: event.parent_binary,
    command_line: event.command_line,
    cwd: event.cwd,
    file_paths: [...event.file_paths],
    window_commands: [...scored.window_commands],
    exec_cues: [...scored.exec_cues],
    detector: detectorId,
    anomaly_score: Number(scored.scores[detectorId].toFixed(4)),
    threshold: Number(threshold.toFixed(4)),
    top_z_features: detector.explain(scored),
  };
}

export interface LlmAnswer {
  verdict: TriageVerdict;
  mitre_id: string;
  confidence: number;
  prompt_injection_flagged: boolean;
  summary: string;
}

/** Strict check of a model reply. Returns a reason instead of repairing a bad answer. */
export function parseLlmAnswer(
  text: string
): { ok: true; answer: LlmAnswer } | { ok: false; reason: string } {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, reason: 'reply was not valid JSON' };
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return { ok: false, reason: 'reply was not a JSON object' };
  }
  const { verdict, mitre_id, confidence, prompt_injection_flagged, summary, ...extra } =
    value as Record<string, unknown>;
  if (Object.keys(extra).length > 0) {
    return { ok: false, reason: `unexpected fields: ${Object.keys(extra).join(', ')}` };
  }
  if (!VERDICTS.includes(verdict as TriageVerdict)) {
    return { ok: false, reason: 'verdict outside the allowed values' };
  }
  if (typeof mitre_id !== 'string' || (mitre_id !== 'None' && !Object.hasOwn(ATTACK_CATALOG, mitre_id))) {
    return { ok: false, reason: 'mitre_id is not in the supported ATT&CK catalogue' };
  }
  if (typeof confidence !== 'number' || !(confidence >= 0 && confidence <= 1)) {
    return { ok: false, reason: 'confidence outside 0..1' };
  }
  if (typeof prompt_injection_flagged !== 'boolean') {
    return { ok: false, reason: 'prompt_injection_flagged is not a boolean' };
  }
  if (typeof summary !== 'string' || summary.trim().length < 10 || summary.length > 1200) {
    return { ok: false, reason: 'summary missing or outside 10..1200 characters' };
  }
  return {
    ok: true,
    answer: {
      verdict: verdict as TriageVerdict,
      mitre_id,
      confidence,
      prompt_injection_flagged,
      summary: summary.trim(),
    },
  };
}
