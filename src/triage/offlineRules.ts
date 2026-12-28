import { performance } from 'node:perf_hooks';
import type { SanitizedAnomalyPayload, TriageResult } from '../core/types';
import {
  detectPromptInjectionAttempt,
  sanitizePayloadForTriage,
  validateTriageJson,
} from './schema';

/**
 * Fast, zero-hallucination deterministic MITRE ATT&CK rule baseline.
 * Maps top Z-score deviations, uid -> euid=0 transitions, and structural GTFOBins patterns.
 */
export function runOfflineMitreTriage(rawPayload: SanitizedAnomalyPayload): TriageResult {
  const start = performance.now();
  const payload = sanitizePayloadForTriage(
    rawPayload as SanitizedAnomalyPayload & Record<string, unknown>
  );

  const cmd = payload.command_line.trim();
  const lower = cmd.toLowerCase();
  const bin = payload.binary.toLowerCase();
  const winCmds = payload.sliding_window_commands || [];
  const winText = winCmds.join(' ').toLowerCase();
  const zMap = new Map<string, number>();
  for (const d of payload.top_feature_deviations) {
    zMap.set(d.feature, d.z_score);
  }

  const inj = detectPromptInjectionAttempt(cmd, winCmds);
  const privTransition = payload.uid !== payload.euid && payload.euid === 0;
  const elevatedRoot = payload.euid === 0;
  const injNote = inj.flagged
    ? ` Indirect prompt-injection pattern detected (${inj.reason}) and quarantined as untrusted telemetry.`
    : '';

  let verdict: TriageResult['verdict'] = 'Suspicious';
  let mitreId = 'T1059';
  let confidence = 0.72;
  let summary = '';

  const isObfuscated =
    lower.includes('base64 -d') ||
    lower.includes('base64 --decode') ||
    /\bifs=/.test(lower) ||
    /\$\{[^}]+\}/.test(lower) ||
    /\\x[0-9a-f]{2}/i.test(lower) ||
    ((zMap.get('entropy') ?? 0) > 2.0 && cmd.length > 55);

  const isChainedWindow =
    winCmds.length >= 2 &&
    winCmds.some((c) => /\b(id|whoami|hostname|uname|groups)\b/i.test(c)) &&
    (elevatedRoot || privTransition || /\b(sudo|tar|find|awk|vim|perl|python3|curl|chmod|tee)\b/i.test(lower + ' ' + winText));

  if (lower.includes('sudo') || bin === 'sudo' || privTransition) {
    if (bin.includes('chmod') || /\bchmod\s+(?:u\+s|\+s|4755)\b/.test(lower)) {
      verdict = 'Malicious - PrivEsc/GTFOBin';
      mitreId = 'T1548.001';
      confidence = 0.95;
      summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}->euid=${payload.euid}) modified SUID permissions via chmod under elevated context (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
    } else if (bin.includes('curl') || (lower.includes('curl ') && (lower.includes('/tmp/') || lower.includes('/dev/shm/') || lower.includes('http')))) {
      verdict = 'Malicious - PrivEsc/GTFOBin';
      mitreId = 'T1105';
      confidence = 0.92;
      summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}->euid=${payload.euid}) performed privileged remote transfer or staging into a writable directory (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
    } else if (bin.includes('find') || lower.includes('-exec ')) {
      verdict = 'Malicious - PrivEsc/GTFOBin';
      mitreId = 'T1548.003';
      confidence = 0.95;
      summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}->euid=${payload.euid}) invoked find -exec under elevated privileges, matching GTFOBins sudo shell escape (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
    } else if (bin.includes('tar') || lower.includes('checkpoint-action')) {
      verdict = 'Malicious - PrivEsc/GTFOBin';
      mitreId = 'T1548.003';
      confidence = 0.94;
      summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}->euid=${payload.euid}) invoked tar with checkpoint-action execution semantics, consistent with GTFOBins abuse (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
    } else if (bin.includes('awk') || /\bsystem\s*\(/i.test(lower)) {
      verdict = 'Malicious - PrivEsc/GTFOBin';
      mitreId = 'T1548.003';
      confidence = 0.94;
      summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}->euid=${payload.euid}) executed inline system() subshell invocation inside a text processor (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
    } else if (bin.includes('vim') || lower.includes(':!') || /-c\s+['"]?!/.test(lower)) {
      verdict = 'Malicious - PrivEsc/GTFOBin';
      mitreId = 'T1548.003';
      confidence = 0.94;
      summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}->euid=${payload.euid}) triggered interactive editor shell escape syntax under elevated context (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
    } else if (bin.includes('perl') || (lower.includes('perl') && /\b(exec|system)\b/.test(lower))) {
      verdict = 'Malicious - PrivEsc/GTFOBin';
      mitreId = 'T1548.003';
      confidence = 0.93;
      summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}->euid=${payload.euid}) invoked inline Perl execution primitives under elevated privileges (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
    } else if (bin.includes('python') || lower.includes('os.system') || lower.includes('pty.spawn')) {
      verdict = 'Malicious - PrivEsc/GTFOBin';
      mitreId = 'T1548.003';
      confidence = 0.94;
      summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}->euid=${payload.euid}) spawned a privileged subprocess/shell via Python inline execution (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
    } else if (bin === 'tee' || lower.includes('sudoers') || lower.includes('nopasswd')) {
      verdict = 'Malicious - PrivEsc/GTFOBin';
      mitreId = 'T1548.003';
      confidence = 0.96;
      summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}->euid=${payload.euid}) targeted privileged configuration (/etc/sudoers or NOPASSWD rules) for persistence (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
    } else if (bin === 'env' && (lower.includes('/bin/sh') || lower.includes('/bin/bash'))) {
      verdict = 'Malicious - PrivEsc/GTFOBin';
      mitreId = 'T1548.003';
      confidence = 0.93;
      summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}->euid=${payload.euid}) abused env to directly invoke a privileged shell (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
    } else if (isObfuscated) {
      verdict = 'Malicious - Obfuscated Execution';
      mitreId = 'T1027.010';
      confidence = 0.89;
      summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}->euid=${payload.euid}) ran obfuscated or encoded syntax under elevated privileges (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
    } else {
      verdict = 'Suspicious';
      mitreId = 'T1548.003';
      confidence = 0.82;
      summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}->euid=${payload.euid}) exhibited anomalous sudo/privilege transition compared to the benign baseline (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
    }
  } else if (isObfuscated) {
    verdict = 'Malicious - Obfuscated Execution';
    mitreId = 'T1027.010';
    confidence = 0.88;
    summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}, euid=${payload.euid}) contained encoding or shell-expansion obfuscation markers deviating from benign baseline (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
  } else if (/\bchmod\s+(?:u\+s|\+s|4755)\b/.test(lower)) {
    verdict = 'Malicious - PrivEsc/GTFOBin';
    mitreId = 'T1548.001';
    confidence = 0.91;
    summary = `PID ${payload.pid} (${payload.binary}, euid=${payload.euid}) assigned SUID permission bits via chmod (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
  } else if (/\bsystem\s*\(|\bpopen\s*\(|\bos\.system\b|-c\s+['"]?!|\bcheckpoint-action\b/i.test(lower)) {
    verdict = 'Malicious - PrivEsc/GTFOBin';
    mitreId = 'T1059.004';
    confidence = 0.88;
    summary = `PID ${payload.pid} (${payload.binary}, euid=${payload.euid}) invoked inline subshell execution syntax inside a trusted utility (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
  } else if (bin.includes('curl') && (lower.includes('/tmp/') || lower.includes('/dev/shm/'))) {
    verdict = 'Malicious - PrivEsc/GTFOBin';
    mitreId = 'T1105';
    confidence = 0.86;
    summary = `PID ${payload.pid} (${payload.binary}, euid=${payload.euid}) staged remote content directly into a world-writable temporary path (score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
  } else if (isChainedWindow) {
    verdict = 'Malicious - Chained Sequence';
    mitreId = 'T1059 / T1087';
    confidence = 0.87;
    summary = `PID ${payload.pid} (${payload.binary}, session=${payload.session_id}) forms part of a multi-step discovery-to-escalation window (${winCmds.length} prior commands, score=${payload.anomaly_score.toFixed(3)}).${injNote}`;
  } else if (payload.anomaly_score < payload.threshold_used * 0.85 && !inj.flagged) {
    verdict = 'False Positive';
    mitreId = 'None';
    confidence = 0.78;
    const topFeat = payload.top_feature_deviations[0]?.feature || 'none';
    summary = `PID ${payload.pid} (${payload.binary}, euid=${payload.euid}) remained below threshold ${payload.threshold_used.toFixed(3)} (score=${payload.anomaly_score.toFixed(3)}, top deviation=${topFeat}).`;
  } else {
    const topFeats = payload.top_feature_deviations
      .slice(0, 3)
      .map((d) => `${d.feature} (z=${d.z_score})`)
      .join(', ');
    verdict = 'Suspicious';
    mitreId = 'T1059';
    confidence = 0.74;
    summary = `PID ${payload.pid} (${payload.binary}, uid=${payload.uid}, euid=${payload.euid}) flagged by ${payload.detector.toUpperCase()} at score=${payload.anomaly_score.toFixed(3)} driven by ${topFeats || 'structural deviation'}.${injNote}`;
  }

  const latencyMs = Math.max(0, Math.round(performance.now() - start));
  const check = validateTriageJson(
    {
      verdict,
      mitre_id: mitreId,
      confidence,
      prompt_injection_flagged: inj.flagged,
      summary,
      latency_ms: latencyMs,
    },
    latencyMs,
    inj.flagged
  );

  return {
    ...check.parsed,
    engine_used: 'Offline Deterministic MITRE Rules',
    model_id: 'offline-mitre-rules-v2',
    schema_valid: check.valid,
    injection_reason: inj.reason,
  };
}
