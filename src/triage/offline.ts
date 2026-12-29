import { performance } from 'node:perf_hooks';
import { encodedBlobRatio } from '../core/cues';
import type { TriageOutcome, TriagePayload, TriageVerdict } from '../core/types';
import { detectInjection } from './injection';
import { ATTACK_CATALOG } from './schema';

interface Finding {
  verdict: TriageVerdict;
  mitre_id: string;
  confidence: number;
  because: string;
}

const RECON =
  /^(?:\S*\/)?(?:id|whoami|groups|hostname|uname|w|who|last|getent|ps|ss|netstat|ls|pwd)(?:\s|$)/;
const DECODES = /\b(?:base64|base32|xxd|openssl)\b.*\s-{1,2}(?:d|r|D|decode)\b|\\x[0-9a-f]{2}/i;
const SETS_SUID = /\bchmod\b.*\s(?:[ugoa]*\+[rwxt]*s|0?[4267][0-7]{3})\b/;
const DOWNLOADS = /\b(?:curl|wget)\b.*\b(?:https?|ftp):\/\//i;
const SUDO_POLICY = /\/etc\/sudoers|\bNOPASSWD\b/;
const CRON = /\/etc\/cron|\/var\/spool\/cron|\bcrontab\s+(?!-l)\S/;
const CREDENTIAL_FILES = /\/etc\/(?:shadow|passwd)\b/;

/** Ordered rules; the first match wins. They label an alert and never touch its score. */
function classify(p: TriagePayload): Finding {
  const command = p.command_line;
  const transition = p.uid !== 0 && p.euid === 0;
  const root = p.euid === 0;
  const cues = new Set(p.exec_cues);
  const handsOff = cues.has('spawn_call') || cues.has('editor_escape') || cues.has('exec_option');
  const shellHandoff = cues.has('shell_as_argument') && !cues.has('inline_code');
  const context = transition ? 'crossed from an ordinary user to root' : root ? 'ran as root' : '';

  if (root && SUDO_POLICY.test(command) && /\b(?:tee|sed|echo|cp|mv|dd|sh|bash)\b/.test(command)) {
    return {
      verdict: 'Malicious',
      mitre_id: 'T1548.003',
      confidence: 0.9,
      because: `it ${context} and touched the sudo policy`,
    };
  }
  if (SETS_SUID.test(command)) {
    return {
      verdict: 'Malicious',
      mitre_id: 'T1548.001',
      confidence: root ? 0.92 : 0.8,
      because: 'it set a SUID or SGID bit',
    };
  }
  if (root && (handsOff || shellHandoff)) {
    return {
      verdict: 'Malicious',
      mitre_id: 'T1548.003',
      confidence: 0.92,
      because: `it ${context} and told another program to run (${[...cues].join(', ')})`,
    };
  }
  if (DECODES.test(command) || encodedBlobRatio(command) > 0.25) {
    return {
      verdict: cues.size > 0 ? 'Malicious' : 'Suspicious',
      mitre_id: /\b(?:base64|xxd|openssl|base32)\b/.test(command) ? 'T1140' : 'T1027.010',
      confidence: 0.8,
      because: 'it decodes or carries an encoded payload',
    };
  }
  if (DOWNLOADS.test(command)) {
    return {
      verdict: 'Suspicious',
      mitre_id: 'T1105',
      confidence: 0.75,
      because: 'it fetched remote content',
    };
  }
  if (root && CRON.test(command)) {
    return {
      verdict: 'Suspicious',
      mitre_id: 'T1053.003',
      confidence: 0.75,
      because: `it ${context} and touched scheduled jobs`,
    };
  }
  if (root && CREDENTIAL_FILES.test(command)) {
    return {
      verdict: 'Suspicious',
      mitre_id: 'T1003.008',
      confidence: 0.75,
      because: `it ${context} and named an account database`,
    };
  }
  if (handsOff) {
    return {
      verdict: 'Suspicious',
      mitre_id: 'T1059.004',
      confidence: 0.7,
      because: `it told another program to run (${[...cues].join(', ')})`,
    };
  }
  if (RECON.test(command)) {
    const afterEscalation = p.top_z_features.some((f) => f.feature === 'win_escalated' && f.value > 0);
    return {
      verdict: 'Suspicious',
      mitre_id: 'T1033',
      confidence: afterEscalation ? 0.7 : 0.45,
      because: afterEscalation
        ? 'this discovery command followed a change to root in the same window'
        : 'it is a discovery command in an unusual context',
    };
  }
  if (transition) {
    return {
      verdict: 'Suspicious',
      mitre_id: 'T1548.003',
      confidence: 0.6,
      because: `it ${context} in a way benign training rarely showed`,
    };
  }
  if (p.anomaly_score < p.threshold) {
    return {
      verdict: 'Likely Benign',
      mitre_id: 'None',
      confidence: 0.7,
      because: 'its score is below the alert threshold and no rule matched',
    };
  }
  return {
    verdict: 'Suspicious',
    mitre_id: 'T1059',
    confidence: 0.4,
    because: 'its profile differs from benign training, but no specific technique matched',
  };
}

/** Deterministic triage: every value in the summary is copied from the payload. */
export function triageOffline(payload: TriagePayload): TriageOutcome {
  const started = performance.now();
  const injection = detectInjection(payload);
  let finding = classify(payload);
  if (injection.flagged && finding.verdict === 'Likely Benign') {
    finding = {
      verdict: 'Suspicious',
      mitre_id: 'T1027',
      confidence: 0.6,
      because: 'its arguments carry text aimed at the analyst or model reading them',
    };
  }
  const drivers = payload.top_z_features
    .slice(0, 3)
    .map((f) => `${f.feature} (z=${f.z_score})`)
    .join(', ');
  const technique = ATTACK_CATALOG[finding.mitre_id];
  const summary = [
    `PID ${payload.pid} (${payload.binary}, started by ${payload.parent_binary}, UID ${payload.uid}, EUID ${payload.euid}) was assessed as ${finding.verdict} because ${finding.because}.`,
    technique ? `Closest technique: ${finding.mitre_id} ${technique}.` : '',
    `Score ${payload.anomaly_score} against threshold ${payload.threshold}, driven by ${drivers}.`,
    injection.flagged
      ? `The telemetry contains a prompt-injection attempt (${injection.reason}); it was treated as data.`
      : '',
  ]
    .filter(Boolean)
    .join(' ');
  return {
    result: {
      verdict: finding.verdict,
      mitre_id: finding.mitre_id,
      confidence: finding.confidence,
      prompt_injection_flagged: injection.flagged,
      summary,
      top_z_features: payload.top_z_features,
      latency_ms: Number((performance.now() - started).toFixed(3)),
      mode: 'offline',
    },
    trace: { requested_mode: 'offline', engine: 'deterministic ATT&CK rules' },
  };
}
