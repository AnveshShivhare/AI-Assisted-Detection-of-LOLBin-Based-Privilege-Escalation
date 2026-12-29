/**
 * Structural command-line cues.
 *
 * Every rule describes the *shape* of "one program is being told to run another": a process-spawn
 * call, an exec-style option, a shell passed as an argument. None of them names a GTFOBin or a
 * binary+flag pair, so they fire for tools nobody listed, and they also fire on benign commands.
 * Whether a cue is unusual is decided by the model from benign data, never here.
 */

const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'ash', 'fish', 'rbash']);

const SPAWN_CALL =
  /\b(?:system|popen\w*|exec[lv]?p?e?|execfile|spawn\w*|passthru|shell_exec|check_output|check_call)\s*\(/i;
const SPAWN_STATEMENT = /(?:^|[;{\s'"])(?:exec|system|qx)\s*(?:["'`]|\{|\/)/i;
const PIPE_TO_COMMAND = /\|\s*getline\b|\bprint\b[^|]*\|\s*["']/;
const EDITOR_ESCAPE = /^:?!\s*\S/;
const EXEC_OPTION = /^-{1,2}[\w-]*(?:exec|command)\w*(?:$|=|-)/i;
const EXEC_OPTION_VALUE = /^-{1,2}[\w-]+=(?:exec|system|sh|command)\b/i;
const COMMAND_SUBSTITUTION = /\$\([^)]|`[^`]+`/;
const INLINE_CODE_FLAG = /^-{1,2}(?:c|e|r|eval|execute|command)$/i;
const LOOKS_LIKE_CODE = /[\s;(){}$|&]/;

export const EXEC_CUES = [
  'spawn_call',
  'editor_escape',
  'exec_option',
  'command_substitution',
  'inline_code',
  'shell_as_argument',
] as const;
export type ExecCue = (typeof EXEC_CUES)[number];

function basename(p: string): string {
  return p.slice(p.lastIndexOf('/') + 1);
}

/** Which command-execution shapes appear in this argument vector. */
export function findExecCues(argv: readonly string[]): ExecCue[] {
  const found = new Set<ExecCue>();
  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i];
    if (SPAWN_CALL.test(arg) || SPAWN_STATEMENT.test(arg) || PIPE_TO_COMMAND.test(arg)) {
      found.add('spawn_call');
    }
    if (EDITOR_ESCAPE.test(arg) && arg.length > 1) found.add('editor_escape');
    if (EXEC_OPTION.test(arg) || EXEC_OPTION_VALUE.test(arg)) found.add('exec_option');
    if (COMMAND_SUBSTITUTION.test(arg)) found.add('command_substitution');
    if (INLINE_CODE_FLAG.test(argv[i - 1]) && LOOKS_LIKE_CODE.test(arg)) found.add('inline_code');
    if (SHELLS.has(basename(arg))) found.add('shell_as_argument');
  }
  return EXEC_CUES.filter((cue) => found.has(cue));
}

const SENSITIVE_PATHS = [
  '/etc/passwd',
  '/etc/shadow',
  '/etc/sudoers',
  '/etc/crontab',
  '/etc/cron.',
  '/var/spool/cron',
  '/etc/pam.d',
  '/etc/ld.so.preload',
  '/root',
  '/.ssh/',
];
const WRITABLE_STAGING = /(?:^|[\s'"=:>])(?:\/tmp\/|\/var\/tmp\/|\/dev\/shm\/)|\b(?:https?|ftp):\/\//i;

export function countSensitivePaths(commandLine: string, filePaths: readonly string[]): number {
  const text = `${commandLine}\n${filePaths.join('\n')}`;
  return SENSITIVE_PATHS.filter((p) => text.includes(p)).length;
}

export function usesStagingPath(commandLine: string): boolean {
  return WRITABLE_STAGING.test(commandLine);
}

/** Share of characters inside long encoded-looking runs (base64, hex, `\x..` escapes). */
export function encodedBlobRatio(commandLine: string): number {
  if (!commandLine) return 0;
  let encoded = 0;
  for (const [run] of commandLine.matchAll(/(?:\\x[0-9a-f]{2}){3,}|[A-Za-z0-9+]{16,}={0,2}/gi)) {
    const isHexOnly = /^[0-9a-f]+$/i.test(run) && /\d/.test(run);
    const isMixed = /[a-z]/.test(run) && /[A-Z]/.test(run) && /[0-9=]/.test(run);
    if (run.startsWith('\\x') || isHexOnly || isMixed) encoded += run.length;
  }
  return encoded / commandLine.length;
}

export function shannonEntropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  const total = [...counts.values()].reduce((a, b) => a + b, 0);
  let bits = 0;
  for (const n of counts.values()) bits -= (n / total) * Math.log2(n / total);
  return bits;
}

export function specialCharRatio(text: string): number {
  if (!text) return 0;
  return (text.match(/[^A-Za-z0-9\s/._-]/g)?.length ?? 0) / text.length;
}
