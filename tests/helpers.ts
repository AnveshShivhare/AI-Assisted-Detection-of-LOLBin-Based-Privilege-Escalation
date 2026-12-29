import { parseAuditdLog } from '../src/core/auditd';
import { FrozenDetector, trainBundle, type FrozenBundle } from '../src/core/bundle';
import { createRng } from '../src/core/rng';
import type { AuditEvent, TriagePayload } from '../src/core/types';

export interface ExecSpec {
  argv: string[];
  epoch?: number;
  ses?: number;
  pid?: number;
  ppid?: number;
  uid?: number;
  euid?: number;
  comm?: string;
  success?: boolean;
}

let serial = 1;

function encode(arg: string): string {
  return /^[\x21\x23-\x7e]+$/.test(arg) ? `"${arg}"` : Buffer.from(arg).toString('hex').toUpperCase();
}

/** The records auditd writes for one execve, in kernel order. */
export function execLines(spec: ExecSpec): string[] {
  const { argv, epoch = 1_790_000_000 + serial, ses = 7, uid = 1000 } = spec;
  const id = `msg=audit(${epoch.toFixed(3)}:${++serial}):`;
  const comm = spec.comm ?? argv[0].split('/').pop()!.slice(0, 15);
  return [
    `type=SYSCALL ${id} arch=c000003e syscall=59 success=${spec.success === false ? 'no exit=-2' : 'yes exit=0'} ppid=${spec.ppid ?? 900} pid=${spec.pid ?? 10_000 + serial} auid=1000 uid=${uid} gid=${uid} euid=${spec.euid ?? uid} ses=${ses} comm=${encode(comm)} exe="/usr/bin/${comm}" key="exec"`,
    `type=EXECVE ${id} argc=${argv.length} ${argv.map((a, i) => `a${i}=${encode(a)}`).join(' ')}`,
    `type=CWD ${id} cwd="/home/ubuntu"`,
    `type=PATH ${id} item=0 name="/usr/bin/${comm}" nametype=NORMAL`,
    `type=PROCTITLE ${id} proctitle=${Buffer.from(argv.join('\0')).toString('hex').toUpperCase()}`,
  ];
}

export function toLog(specs: ExecSpec[]): string {
  return `${specs.flatMap(execLines).join('\n')}\n`;
}

export function toEvents(specs: ExecSpec[]): AuditEvent[] {
  return parseAuditdLog(toLog(specs)).events;
}

const COMMANDS = [
  ['ls', '-la'],
  ['git', 'status'],
  ['cat', 'notes.txt'],
  ['grep', '-rn', 'main', 'src'],
  ['tar', '-czf', 'backup.tar.gz', 'project'],
  ['python3', 'report.py', '--day', '4'],
  ['systemctl', 'status', 'cron'],
  ['df', '-h'],
];

/** Ordinary-looking activity: enough variety to train on, always the same for a given seed. */
export function benignSpecs(count: number, seed = 1): ExecSpec[] {
  const rng = createRng(seed);
  return Array.from({ length: count }, (_, i) => ({
    argv: [...COMMANDS[Math.floor(rng() * COMMANDS.length)], ...(rng() < 0.3 ? [`f${i % 40}`] : [])],
    epoch: 1_790_000_000 + i,
    ses: 10 + Math.floor(i / 25),
    euid: rng() < 0.1 ? 0 : 1000,
  }));
}

/** The benign log every small test model is trained on. */
export const TRAINING_EVENTS = toEvents(benignSpecs(600));

export function trainSmall(): FrozenBundle {
  return trainBundle({
    events: TRAINING_EVENTS,
    sourceFile: 'test',
    sourceSha256: 'test',
    forest: { trees: 40 },
  });
}

/** Loads through JSON, the way every inference path does. */
export function smallDetector(): FrozenDetector {
  return new FrozenDetector(JSON.parse(JSON.stringify(trainSmall())), 'test_bundle.json');
}

export const AWK_ESCAPE: ExecSpec = {
  argv: ['awk', 'BEGIN {system("/bin/sh -c id")}'],
  ses: 500,
  uid: 0,
  euid: 0,
};

export function samplePayload(overrides: Partial<TriagePayload> = {}): TriagePayload {
  return {
    event_id: '1790000000.000:5',
    timestamp: '2026-10-22T00:00:00.000Z',
    host: 'lab',
    session_id: 'audit_ses_5',
    pid: 4242,
    ppid: 4200,
    uid: 1000,
    euid: 0,
    binary: 'awk',
    parent_binary: 'sudo',
    command_line: 'awk BEGIN {system("/bin/sh")}',
    cwd: '/home/ubuntu',
    file_paths: ['/usr/bin/awk'],
    window_commands: ['id'],
    exec_cues: ['spawn_call'],
    detector: 'iforest',
    anomaly_score: 0.7,
    threshold: 0.56,
    top_z_features: [],
    ...overrides,
  };
}
