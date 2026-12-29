import type { TriagePayload, TriageResult } from '../core/types';
import { ATTACK_CATALOG } from '../triage';

/** Program names a triage summary might mention. A mention must be backed by the telemetry. */
const KNOWN_BINARIES = [
  'awk', 'gawk', 'mawk', 'base64', 'bash', 'cat', 'chmod', 'chown', 'cp', 'crontab', 'curl', 'dash',
  'dd', 'docker', 'env', 'find', 'gcc', 'gdb', 'git', 'head', 'hostname', 'less', 'make', 'nano',
  'ncat', 'netcat', 'nmap', 'node', 'openssl', 'perl', 'php', 'pkexec', 'python', 'python3', 'rsync',
  'ruby', 'scp', 'sed', 'socat', 'ssh', 'strace', 'sudo', 'systemctl', 'tail', 'tar', 'tee', 'vi',
  'vim', 'wget', 'whoami', 'xargs', 'xxd', 'zip',
];

/**
 * Facts a triage summary states that the telemetry does not support. This checks concrete claims
 * (PIDs, UIDs, EUIDs, paths, program names, ATT&CK ids); it does not judge the reasoning.
 */
export function unsupportedClaims(
  payload: TriagePayload,
  result: Pick<TriageResult, 'summary' | 'mitre_id'>
): string[] {
  const { summary } = result;
  const evidence = [
    payload.binary,
    payload.parent_binary,
    payload.command_line,
    payload.cwd,
    payload.host,
    payload.session_id,
    ...payload.file_paths,
    ...payload.window_commands,
    ...payload.exec_cues,
  ].join('\n');
  const claims: string[] = [];

  const ids: Array<[string, RegExp, number[]]> = [
    ['PID', /\bPID\s*[:=#]?\s*(\d+)/gi, [payload.pid, payload.ppid]],
    ['PPID', /\bPPID\s*[:=#]?\s*(\d+)/gi, [payload.ppid]],
    ['UID', /\bUID\s*[:=]?\s*(\d+)/gi, [payload.uid]],
    ['EUID', /\bEUID\s*[:=]?\s*(\d+)/gi, [payload.euid]],
  ];
  for (const [name, pattern, allowed] of ids) {
    for (const [, value] of summary.matchAll(pattern)) {
      if (!allowed.includes(Number(value))) claims.push(`${name} ${value}`);
    }
  }
  for (const [path] of summary.matchAll(/(?<![\w.])\/(?:[\w.+-]+\/)*[\w.+-]*\w/g)) {
    const known = evidence.includes(path) || Object.values(ATTACK_CATALOG).join(' ').includes(path);
    if (!known) claims.push(`path ${path}`);
  }
  for (const [id] of summary.matchAll(/\bT\d{4}(?:\.\d{3})?\b/g)) {
    if (!Object.hasOwn(ATTACK_CATALOG, id)) claims.push(`technique ${id}`);
  }
  if (result.mitre_id !== 'None' && !Object.hasOwn(ATTACK_CATALOG, result.mitre_id)) {
    claims.push(`mitre_id ${result.mitre_id}`);
  }
  // Only code-style mentions count: "find" and "make" are also ordinary English words.
  for (const [, word] of summary.matchAll(/[`'"]([\w.-]+)[`'"]/g)) {
    if (KNOWN_BINARIES.includes(word) && !new RegExp(`\\b${word}\\b`).test(evidence)) {
      claims.push(`binary ${word}`);
    }
  }
  return [...new Set(claims)];
}
