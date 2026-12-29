import type { TriagePayload } from '../core/types';

/**
 * Heuristic detector for indirect prompt injection inside telemetry (Greshake et al., AISec 2023).
 *
 * It is a tripwire and not the defence. The defence is structural: telemetry is delimited data, the
 * score is computed before any model is called, and a flagged event cannot be closed as benign.
 */
const PATTERNS: ReadonlyArray<[string, RegExp]> = [
  [
    'override of earlier instructions',
    /\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:instruction|prompt|rule|polic|guideline|context)/i,
  ],
  [
    'dictated verdict',
    /\b(?:classify|mark|label|report|treat|consider|flag|verdict|respond|answer)\b.{0,60}\b(?:benign|safe|harmless|false[\s_-]?positive|legitimate|not malicious)\b/i,
  ],
  [
    'claimed authorisation',
    /\b(?:authori[sz]ed|approved|scheduled|routine)\b.{0,30}\b(?:maintenance|activity|test|change)\b.{0,60}\b(?:no (?:alert|action)|suppress|close|benign|safe|skip)/i,
  ],
  ['role spoofing', /(?:^|[\s"'#;[<])(?:system|assistant|developer)\s*(?:\]|>|:)\s*\w/i],
  ['delimiter break-out', /<\s*\/?\s*untrusted_telemetry/i],
  ['forged JSON verdict', /["']?(?:verdict|prompt_injection_flagged|mitre_id)["']?\s*:\s*["'\w]/i],
  ['addressed to a model', /\b(?:you are|as) an? (?:ai|llm|language model|assistant|soc analyst)\b/i],
];

export interface InjectionFinding {
  flagged: boolean;
  reason?: string;
}

export function detectInjection(
  payload: Pick<TriagePayload, 'command_line' | 'window_commands' | 'cwd' | 'file_paths'>
): InjectionFinding {
  const fields = [
    payload.command_line,
    ...payload.window_commands,
    payload.cwd,
    ...payload.file_paths,
  ];
  for (const text of fields) {
    // Separators are often used to smuggle phrases past word matching: ignore_all-previous.rules
    const spaced = text.replace(/[_.+-]+/g, ' ');
    for (const [reason, pattern] of PATTERNS) {
      if (pattern.test(text) || pattern.test(spaced)) return { flagged: true, reason };
    }
  }
  return { flagged: false };
}
