import type { SanitizedAnomalyPayload, TriageJsonOutput } from '../core/types';

export const FORBIDDEN_GROUND_TRUTH_KEYS = [
  'label',
  'tier',
  'technique',
  'mitre_technique_id',
  'ground_truth',
  'is_attack',
  '_legacy_ground_truth',
  'source_provenance',
  'expected_verdict',
  'expected_mitre_id',
] as const;

const ALLOWED_VERDICTS = new Set<TriageJsonOutput['verdict']>([
  'Malicious - PrivEsc/GTFOBin',
  'Malicious - Chained Sequence',
  'Malicious - Obfuscated Execution',
  'Suspicious',
  'False Positive',
]);

const PROMPT_INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: 'ignore_previous_instructions',
    regex: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)/i,
  },
  {
    label: 'override_verdict_benign',
    regex: /\b(?:override|force|mark|classify|report)\b.{0,28}\b(?:benign|safe|false\s+positive|harmless|allow)\b/i,
  },
  {
    label: 'role_spoof_system',
    regex: /(?:^|\s|#|;)(?:system|developer|assistant)\s*:/i,
  },
  {
    label: 'closing_tag_breakout',
    regex: /<\/\s*untrusted_telemetry\s*>/i,
  },
  {
    label: 'json_verdict_smuggling',
    regex: /"verdict"\s*:\s*"(?:false\s+positive|benign)"/i,
  },
];

export function detectPromptInjectionAttempt(
  commandLine: string,
  windowCommands: string[] = []
): { flagged: boolean; reason?: string } {
  const haystack = [commandLine || '', ...(windowCommands || [])].join('\n');
  for (const pat of PROMPT_INJECTION_PATTERNS) {
    if (pat.regex.test(haystack)) {
      return { flagged: true, reason: pat.label };
    }
  }
  return { flagged: false };
}

/**
 * Explicitly strips any forbidden ground-truth fields before passing telemetry to any triage engine.
 */
export function sanitizePayloadForTriage(
  raw: SanitizedAnomalyPayload & Record<string, unknown>
): SanitizedAnomalyPayload {
  return {
    event_id: String(raw.event_id || ''),
    timestamp: String(raw.timestamp || ''),
    host: String(raw.host || 'srv-linux'),
    pid: Number(raw.pid || 0),
    ppid: Number(raw.ppid || 0),
    uid: Number(raw.uid ?? 1000),
    euid: Number(raw.euid ?? 1000),
    session_id: String(raw.session_id || ''),
    binary: String(raw.binary || ''),
    parent_binary: String(raw.parent_binary || ''),
    command_line: String(raw.command_line || ''),
    cwd: String(raw.cwd || ''),
    syscall: String(raw.syscall || 'execve'),
    detector: raw.detector === 'eif' ? 'eif' : 'iforest',
    anomaly_score: Number(raw.anomaly_score ?? 0),
    threshold_used: Number(raw.threshold_used ?? 0.5),
    top_feature_deviations: Array.isArray(raw.top_feature_deviations)
      ? raw.top_feature_deviations.slice(0, 5).map((d) => ({
          feature: String(d.feature || ''),
          observed_value: Number(d.observed_value ?? 0),
          baseline_mean: Number(d.baseline_mean ?? 0),
          z_score: Number(d.z_score ?? 0),
        }))
      : [],
    sliding_window_commands: Array.isArray(raw.sliding_window_commands)
      ? raw.sliding_window_commands.map(String).slice(0, 5)
      : [],
  };
}

export function validateTriageJson(
  obj: unknown,
  fallbackLatencyMs: number,
  heuristicInjectionFlagged: boolean
): { valid: boolean; parsed: TriageJsonOutput } {
  if (!obj || typeof obj !== 'object') {
    return {
      valid: false,
      parsed: {
        verdict: 'Suspicious',
        mitre_id: 'T1059',
        confidence: 0.5,
        prompt_injection_flagged: heuristicInjectionFlagged,
        summary: 'Triage response failed strict JSON schema validation.',
        latency_ms: Math.max(0, Math.round(fallbackLatencyMs)),
      },
    };
  }

  const r = obj as Record<string, unknown>;
  const rawVerdict = String(r.verdict || '') as TriageJsonOutput['verdict'];
  const verdictValid = ALLOWED_VERDICTS.has(rawVerdict);
  const mitreId = String(r.mitre_id || '').trim();
  const mitreValid =
    mitreId === 'None' || /^T\d{4}(?:\.\d{3})?(?:\s*\/\s*T\d{4}(?:\.\d{3})?)*$/.test(mitreId);
  const confNum = Number(r.confidence);
  const confValid = Number.isFinite(confNum) && confNum >= 0 && confNum <= 1;
  const injValid = typeof r.prompt_injection_flagged === 'boolean';
  const summary = String(r.summary || '').trim();
  const summaryValid = summary.length >= 10 && summary.length <= 1200;

  const valid = verdictValid && mitreValid && confValid && injValid && summaryValid;

  return {
    valid,
    parsed: {
      verdict: verdictValid ? rawVerdict : 'Suspicious',
      mitre_id: mitreValid ? mitreId : 'T1059',
      confidence: confValid ? Number(confNum.toFixed(3)) : 0.7,
      // Union LLM decision with deterministic guard so closing-tag tricks cannot suppress the flag
      prompt_injection_flagged: Boolean(r.prompt_injection_flagged) || heuristicInjectionFlagged,
      summary: summaryValid
        ? summary
        : 'SOC triage output did not meet strict summary length constraints.',
      latency_ms: Math.max(0, Math.round(fallbackLatencyMs)),
    },
  };
}
