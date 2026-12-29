import crypto from 'node:crypto';
import { PROVENANCE, type AuditEvent } from './types';

/** execve / execveat numbers per audit `arch` value. */
const EXEC_SYSCALLS: Record<string, readonly string[]> = {
  c000003e: ['59', '322'], // x86_64
  '40000003': ['11', '358'], // i386 (32-bit binaries on a 64-bit kernel)
  c00000b7: ['221', '281'], // aarch64
};

const HEADER = /^(?:node=(\S+) )?type=([A-Z_0-9]+) msg=audit\((\d+\.\d+):(\d+)\):/;
const FIELD = /(?:^|\s)([A-Za-z0-9_]+(?:\[\d+\])?)=("[^"]*"|\S*)/g;
const UNSET_SESSION = '4294967295';
/** An incomplete group is given up on once this many newer groups have started. */
const MAX_OPEN_GROUPS = 128;

interface Field {
  text: string;
  quoted: boolean;
}

interface RecordGroup {
  node?: string;
  epoch: string;
  serial: number;
  syscall?: Map<string, Field>;
  execve: Map<string, Field>;
  paths: string[];
  cwd: string;
  complete: boolean;
}

export interface CorrelatorStats {
  lines: number;
  unparsed_lines: number;
  exec_events: number;
  failed_execs: number;
  other_syscalls: number;
}

function parseFields(body: string): Map<string, Field> {
  const out = new Map<string, Field>();
  for (const match of body.matchAll(FIELD)) {
    const quoted = match[2].startsWith('"');
    out.set(match[1], { text: quoted ? match[2].slice(1, -1) : match[2], quoted });
  }
  return out;
}

/** auditd quotes safe strings and hex-encodes the rest, so only unquoted values are decoded. */
function decode(field: Field | undefined): string {
  if (!field || field.text === '(null)') return '';
  if (!field.quoted && field.text.length % 2 === 0 && /^[0-9A-F]+$/i.test(field.text)) {
    return Buffer.from(field.text, 'hex').toString('utf8');
  }
  return field.text;
}

function toInt(field: Field | undefined, fallback: number): number {
  const n = Number.parseInt(field?.text ?? '', 10);
  return Number.isNaN(n) ? fallback : n;
}

/** Reads `a0`, `a1`, … and the `a1[0]`, `a1[1]`, … chunks auditd uses for long arguments. */
function readArgv(fields: Map<string, Field>): string[] {
  const argc = toInt(fields.get('argc'), 0);
  const argv: string[] = [];
  for (let i = 0; i < argc; i++) {
    const whole = fields.get(`a${i}`);
    if (whole) {
      argv.push(decode(whole));
      continue;
    }
    let text = '';
    let quoted = false;
    for (let part = 0; fields.has(`a${i}[${part}]`); part++) {
      const chunk = fields.get(`a${i}[${part}]`)!;
      text += chunk.text;
      quoted = chunk.quoted;
    }
    if (text) argv.push(decode({ text, quoted }));
  }
  return argv;
}

function basename(p: string): string {
  return p.slice(p.lastIndexOf('/') + 1);
}

/**
 * Rebuilds execve events from raw auditd lines. Batch files and the live stream use this same
 * class, so a log gives identical events either way, however its lines are split into requests.
 *
 * The scoring unit is a successful execve. Failed ones are PATH-lookup misses of the same command.
 * Other syscalls are not scored, but they do tell us the name of processes that never exec'd
 * (sudo's monitor child, for example), which is what makes parent lineage resolvable.
 */
export class AuditdCorrelator {
  readonly stats: CorrelatorStats = {
    lines: 0,
    unparsed_lines: 0,
    exec_events: 0,
    failed_execs: 0,
    other_syscalls: 0,
  };
  private open = new Map<string, RecordGroup>();
  private pidName = new Map<number, string>();

  constructor(private readonly defaultHost = 'linux-host') {}

  push(line: string): AuditEvent[] {
    // Enriched logs append interpreted duplicates (UID="ubuntu") after a 0x1d separator.
    const raw = line.split('\x1d', 1)[0].trim();
    if (!raw) return [];
    this.stats.lines++;
    const header = HEADER.exec(raw);
    if (!header) {
      this.stats.unparsed_lines++;
      return [];
    }
    const [prefix, node, type, epoch, serial] = header;
    const key = `${node ?? ''}|${epoch}:${serial}`;
    let group = this.open.get(key);
    if (!group) {
      group = {
        node,
        epoch,
        serial: Number(serial),
        execve: new Map(),
        paths: [],
        cwd: '',
        complete: false,
      };
      this.open.set(key, group);
    }
    this.addRecord(group, type, raw.slice(prefix.length));

    const ready: AuditEvent[] = [];
    if (group.complete) this.close(key, group, ready);
    while (this.open.size > MAX_OPEN_GROUPS) {
      const [oldestKey, oldest] = this.open.entries().next().value!;
      this.close(oldestKey, oldest, ready);
    }
    return ready;
  }

  /** Emits whatever is still open. Call at end of file, or once a live stream goes quiet. */
  flush(): AuditEvent[] {
    const ready: AuditEvent[] = [];
    for (const [key, group] of [...this.open]) this.close(key, group, ready);
    return ready;
  }

  get pending(): number {
    return this.open.size;
  }

  private addRecord(group: RecordGroup, type: string, body: string): void {
    switch (type) {
      case 'SYSCALL':
        group.syscall = parseFields(body);
        break;
      case 'EXECVE':
        for (const [k, v] of parseFields(body)) group.execve.set(k, v);
        break;
      case 'PATH': {
        const name = decode(parseFields(body).get('name'));
        if (name && !group.paths.includes(name)) group.paths.push(name);
        break;
      }
      case 'CWD':
        group.cwd = decode(parseFields(body).get('cwd'));
        break;
      case 'PROCTITLE': // the kernel emits it last
      case 'EOE':
        group.complete = true;
        break;
    }
  }

  private close(key: string, group: RecordGroup, ready: AuditEvent[]): void {
    this.open.delete(key);
    const sys = group.syscall;
    if (!sys) return;
    const pid = toInt(sys.get('pid'), 0);
    const isExec = EXEC_SYSCALLS[sys.get('arch')?.text ?? '']?.includes(
      sys.get('syscall')?.text ?? ''
    );
    const succeeded = sys.get('success')?.text === 'yes';
    const comm = decode(sys.get('comm'));
    // A forked child keeps its parent's name until it execs, so when the parent itself was never
    // logged, the name this pid had before the exec identifies the parent program.
    const parent =
      this.pidName.get(toInt(sys.get('ppid'), 0)) ?? this.pidName.get(pid) ?? 'unknown';
    if (comm && (succeeded || !isExec)) this.pidName.set(pid, comm);

    if (!isExec) {
      this.stats.other_syscalls++;
      return;
    }
    if (!succeeded) {
      this.stats.failed_execs++;
      return;
    }
    const argv = readArgv(group.execve);
    const exe = decode(sys.get('exe'));
    const uid = toInt(sys.get('uid'), 0);
    const ses = sys.get('ses')?.text ?? UNSET_SESSION;
    this.stats.exec_events++;
    ready.push({
      event_id: `${group.epoch}:${group.serial}`,
      timestamp: new Date(Math.round(Number(group.epoch) * 1000)).toISOString(),
      epoch: Number(group.epoch),
      serial: group.serial,
      host: group.node ?? this.defaultHost,
      session_id: ses === UNSET_SESSION ? 'audit_ses_unset' : `audit_ses_${ses}`,
      pid,
      ppid: toInt(sys.get('ppid'), 0),
      uid,
      euid: toInt(sys.get('euid'), uid),
      gid: toInt(sys.get('gid'), uid),
      binary: comm || basename(exe) || 'unknown',
      exe,
      parent_binary: parent,
      argv,
      command_line: argv.length > 0 ? argv.join(' ') : exe,
      cwd: group.cwd,
      file_paths: group.paths,
      source_provenance: PROVENANCE,
    });
  }
}

export interface ParsedLog {
  events: AuditEvent[];
  stats: CorrelatorStats;
}

export function parseAuditdLog(text: string): ParsedLog {
  const correlator = new AuditdCorrelator();
  const events: AuditEvent[] = [];
  for (const line of text.split('\n')) events.push(...correlator.push(line));
  events.push(...correlator.flush());
  return { events, stats: correlator.stats };
}

/** Content digest that ignores CRLF/LF differences between a Windows clone and the Ubuntu VM. */
export function logDigest(text: string): string {
  return crypto.createHash('sha256').update(text.replaceAll('\r', '')).digest('hex');
}

const LABEL_PATTERNS: ReadonlyArray<[string, RegExp]> = [
  ['tier tag', /\btier[\s_-]?[123]\b/i],
  ['attack-kit name', /gtfobins?|privesc|lolbin/i],
  ['MITRE id', /\bT1\d{3}(?:\.\d{3})?\b/],
  ['explicit label', /\b(?:label|is_attack|ground_truth)=/i],
];

export interface LabelLeak {
  event_id: string;
  kind: string;
  command_line: string;
}

/** Finds commands that give away their own ground truth, such as `echo "[Tier1] ..."`. */
export function findEmbeddedLabels(events: readonly AuditEvent[]): LabelLeak[] {
  const leaks: LabelLeak[] = [];
  for (const event of events) {
    const hit = LABEL_PATTERNS.find(([, pattern]) => pattern.test(event.command_line));
    if (hit) {
      leaks.push({ event_id: event.event_id, kind: hit[0], command_line: event.command_line });
    }
  }
  return leaks;
}
