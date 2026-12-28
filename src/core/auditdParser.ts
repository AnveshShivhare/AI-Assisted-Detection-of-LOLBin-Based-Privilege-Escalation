import type { AuditdEvent, DataProvenance } from './types';

function makeEventId(prefix: string, seq: number): string {
  return `${prefix}-${seq}-${Math.abs((seq * 2654435761) >>> 0).toString(16)}`;
}

function parseAuditdTimestamp(tsStr: string): string {
  const trimmed = (tsStr || '').trim();
  if (!trimmed) return new Date().toISOString();

  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    const epochMs = Math.round(parseFloat(trimmed) * 1000);
    if (!Number.isNaN(epochMs)) {
      return new Date(epochMs).toISOString();
    }
  }

  const normalized = trimmed.includes('T') ? trimmed : `${trimmed.replace(' ', 'T')}Z`;
  const parsed = Date.parse(normalized);
  if (!Number.isNaN(parsed)) {
    return new Date(parsed).toISOString();
  }
  return new Date().toISOString();
}

function parseKeyValuePairs(line: string): Record<string, string> {
  const kvs: Record<string, string> = {};
  const pattern = /([a-zA-Z0-9_]+)=(?:"((?:\\.|[^"\\])*)"|([^\s]+))/g;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(line)) !== null) {
    const key = match[1];
    kvs[key] = match[2] !== undefined ? match[2].replace(/\\"/g, '"') : match[3];
  }
  return kvs;
}

function resolveIntId(val: unknown, fallback = 1000): number {
  if (val === null || val === undefined) return fallback;
  const s = String(val).trim();
  if (s.toLowerCase() === 'root') return 0;
  const n = parseInt(s, 10);
  return Number.isNaN(n) ? fallback : n;
}

function basenamePosix(filePath: string): string {
  const parts = (filePath || '').replace(/\\/g, '/').split('/').filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1] : '';
}

function decodeHexIfPossible(hexStr: string): string {
  if (!/^[0-9a-fA-F]+$/.test(hexStr) || hexStr.length % 2 !== 0) {
    return hexStr;
  }
  try {
    const bytes = new Uint8Array(hexStr.length / 2);
    for (let i = 0; i < hexStr.length; i += 2) {
      bytes[i / 2] = parseInt(hexStr.slice(i, i + 2), 16);
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes).replace(/\0/g, ' ').trim();
  } catch {
    return hexStr;
  }
}

function decodeAuditdArg(rawArg: string): string {
  if (rawArg.length >= 2 && rawArg.length % 2 === 0 && /^[0-9A-F]+$/.test(rawArg)) {
    const decoded = decodeHexIfPossible(rawArg);
    if (/^[\x20-\x7E\t]+$/.test(decoded)) {
      return decoded;
    }
  }
  return rawArg;
}

function buildEventFromGroup(
  groupKey: string,
  recList: Array<Record<string, string>>,
  rawLines: string[],
  pidToComm: Map<number, string>,
  seq: number,
  host: string,
  provenance: DataProvenance
): AuditdEvent | null {
  const syscallRec = recList.find((r) => r._type === 'SYSCALL');
  const execveRec = recList.find((r) => r._type === 'EXECVE');
  const proctitleRec = recList.find((r) => r._type === 'PROCTITLE');
  const cwdRec = recList.find((r) => r._type === 'CWD');
  const pathRecs = recList.filter((r) => r._type === 'PATH');

  if (!syscallRec && !execveRec) return null;

  const primary = (syscallRec || execveRec)!;
  const msgId = primary._msg_id || groupKey;
  const tsIso = parseAuditdTimestamp(primary._timestamp_raw || '');

  const pid = resolveIntId(primary.pid, 1000);
  const ppid = resolveIntId(primary.ppid, 1);
  const uid = resolveIntId(primary.uid, 1000);
  const euid = resolveIntId(primary.euid, uid);
  const gid = resolveIntId(primary.gid, uid);
  const user = primary.auid || primary.uid || (uid === 0 ? 'root' : 'ubuntu');
  let binary = primary.comm || '';
  const exe = primary.exe || '';

  let cmdArgs: string[] = [];
  if (execveRec) {
    const argKeys = Object.keys(execveRec)
      .filter((k) => /^a\d+$/.test(k))
      .sort((a, b) => parseInt(a.slice(1), 10) - parseInt(b.slice(1), 10));
    cmdArgs = argKeys
      .map((k) => execveRec[k])
      .filter((v) => v !== undefined && v !== null)
      .map(decodeAuditdArg);
  }

  let commandLine = '';
  if (cmdArgs.length > 0) {
    commandLine = cmdArgs.join(' ');
  } else if (proctitleRec && proctitleRec.proctitle) {
    commandLine = decodeHexIfPossible(proctitleRec.proctitle);
  } else if (exe) {
    commandLine = exe;
  } else {
    commandLine = binary;
  }

  if (!binary && exe) {
    binary = basenamePosix(exe);
  }

  const resolvedBinary = binary || 'unknown';
  const parentBinary = pidToComm.get(ppid) || 'unknown';
  if (pid > 0 && resolvedBinary !== 'unknown') {
    pidToComm.set(pid, resolvedBinary);
  }

  const fileTouches: string[] = [];
  for (const pr of pathRecs) {
    if (pr.name && !fileTouches.includes(pr.name)) {
      fileTouches.push(pr.name);
    }
  }

  const sessionNum = primary.ses || `ppid_${ppid}`;
  const sessionId = sessionNum.startsWith('audit_ses_') ? sessionNum : `audit_ses_${sessionNum}`;

  return {
    event_id: makeEventId('audit', seq),
    audit_msg_id: msgId,
    timestamp: tsIso,
    host,
    pid,
    ppid,
    uid,
    euid,
    gid,
    session_id: sessionId,
    binary: resolvedBinary,
    binary_path: exe,
    parent_binary: parentBinary,
    command_line: commandLine,
    cwd: cwdRec?.cwd || '',
    syscall: primary.syscall || 'execve',
    success: primary.success || 'yes',
    key: primary.key || '',
    user: String(user),
    file_touches: fileTouches,
    source_provenance: provenance,
    raw_event: rawLines.join('\n'),
  };
}

/**
 * Reconstructs correlated Linux auditd events (SYSCALL/EXECVE/PATH/CWD/PROCTITLE)
 * in chronological order. Strictly Linux auditd telemetry only (no Windows Sysmon).
 */
export function parseAuditdLog(
  logText: string,
  host = 'srv-linux-live',
  provenance: DataProvenance = 'REAL_AUDITD'
): AuditdEvent[] {
  const lines = (logText || '').split(/\r?\n/);
  const msgRegex = /msg=audit\((.+?):(\d+)\)/;
  const typeRegex = /type=([A-Z_]+)/;

  const groups = new Map<string, Array<Record<string, string>>>();
  const rawLogs = new Map<string, string[]>();

  for (const rawLine of lines) {
    const lineStr = rawLine.trim();
    if (!lineStr) continue;

    const typeMatch = typeRegex.exec(lineStr);
    const recType = typeMatch ? typeMatch[1] : 'UNKNOWN';

    const mMatch = msgRegex.exec(lineStr);
    if (!mMatch) continue;

    const tsRaw = mMatch[1];
    const eventId = mMatch[2];
    const groupKey = `${tsRaw}:${eventId}`;

    if (!groups.has(groupKey)) {
      groups.set(groupKey, []);
      rawLogs.set(groupKey, []);
    }

    const kvs = parseKeyValuePairs(lineStr);
    kvs._type = recType;
    kvs._timestamp_raw = tsRaw;
    kvs._msg_id = eventId;
    groups.get(groupKey)!.push(kvs);
    rawLogs.get(groupKey)!.push(lineStr);
  }

  const orderedEntries = Array.from(groups.entries()).sort((a, b) => {
    const aPrimary = a[1][0];
    const bPrimary = b[1][0];
    const aMs = Date.parse(parseAuditdTimestamp(aPrimary?._timestamp_raw || ''));
    const bMs = Date.parse(parseAuditdTimestamp(bPrimary?._timestamp_raw || ''));
    if (aMs !== bMs) return aMs - bMs;
    return Number(aPrimary?._msg_id || 0) - Number(bPrimary?._msg_id || 0);
  });

  const pidToComm = new Map<number, string>();
  const events: AuditdEvent[] = [];
  let seq = 0;

  for (const [groupKey, recList] of orderedEntries) {
    const ev = buildEventFromGroup(
      groupKey,
      recList,
      rawLogs.get(groupKey) || [],
      pidToComm,
      seq,
      host,
      provenance
    );
    if (ev) {
      events.push(ev);
      seq++;
    }
  }

  return events;
}

/**
 * Formats an AuditdEvent back into authentic raw Linux auditd SYSCALL/EXECVE/CWD/PROCTITLE lines
 * for real-time replay streaming into POST /api/ingest/live without fabricating fake telemetry.
 */
export function formatEventAsAuditdLines(ev: AuditdEvent, msgSeq: number): string[] {
  const epochMs = Date.parse(ev.timestamp);
  const epochSec = Number.isNaN(epochMs) ? (Date.now() / 1000).toFixed(3) : (epochMs / 1000).toFixed(3);
  const sesRaw = ev.session_id.replace(/^audit_ses_/, '') || '1';
  const sesNum = /^\d+$/.test(sesRaw) ? sesRaw : '10';
  const tokens = (ev.command_line || ev.binary).split(/\s+/).filter(Boolean);
  const execArgs = tokens
    .map((tok, idx) => `a${idx}="${tok.replace(/"/g, '\\"')}"`)
    .join(' ');
  const exePath = ev.binary_path || `/usr/bin/${ev.binary}`;
  const cwd = ev.cwd || '/home/ubuntu';
  const lines = [
    `type=SYSCALL msg=audit(${epochSec}:${msgSeq}): arch=c000003e syscall=59 success=${ev.success || 'yes'} exit=0 ppid=${ev.ppid} pid=${ev.pid} auid=${ev.uid} uid=${ev.uid} gid=${ev.gid} euid=${ev.euid} suid=${ev.euid} fsuid=${ev.euid} ses=${sesNum} comm="${ev.binary}" exe="${exePath}" key="${ev.key || 'exec_log'}"`,
    `type=EXECVE msg=audit(${epochSec}:${msgSeq}): argc=${tokens.length} ${execArgs}`,
    `type=CWD msg=audit(${epochSec}:${msgSeq}): cwd="${cwd}"`,
  ];
  for (let i = 0; i < Math.min(ev.file_touches.length, 2); i++) {
    lines.push(
      `type=PATH msg=audit(${epochSec}:${msgSeq}): item=${i} name="${ev.file_touches[i]}" nametype=NORMAL`
    );
  }
  return lines;
}

/**
 * Stateful streaming auditd line correlator used by POST /api/ingest/live.
 */
export class AuditdStreamCorrelator {
  private pendingGroups = new Map<string, { recs: Array<Record<string, string>>; lines: string[]; touchedAt: number }>();
  private pidToComm = new Map<number, string>();
  private seq = 0;

  public pushLines(
    rawLines: string[],
    host = 'srv-linux-live',
    provenance: DataProvenance = 'REAL_AUDITD',
    flushAll = false
  ): AuditdEvent[] {
    const msgRegex = /msg=audit\((.+?):(\d+)\)/;
    const typeRegex = /type=([A-Z_]+)/;
    const now = Date.now();
    const touchedKeys = new Set<string>();

    for (const line of rawLines) {
      const trimmed = (line || '').trim();
      if (!trimmed) continue;
      const mMatch = msgRegex.exec(trimmed);
      if (!mMatch) continue;
      const typeMatch = typeRegex.exec(trimmed);
      const recType = typeMatch ? typeMatch[1] : 'UNKNOWN';
      const tsRaw = mMatch[1];
      const msgId = mMatch[2];
      const key = `${tsRaw}:${msgId}`;
      touchedKeys.add(key);

      let group = this.pendingGroups.get(key);
      if (!group) {
        group = { recs: [], lines: [], touchedAt: now };
        this.pendingGroups.set(key, group);
      }
      const kvs = parseKeyValuePairs(trimmed);
      kvs._type = recType;
      kvs._timestamp_raw = tsRaw;
      kvs._msg_id = msgId;
      group.recs.push(kvs);
      group.lines.push(trimmed);
      group.touchedAt = now;
    }

    const ready: AuditdEvent[] = [];
    for (const [key, group] of Array.from(this.pendingGroups.entries())) {
      const hasSyscall = group.recs.some((r) => r._type === 'SYSCALL');
      const hasExecve = group.recs.some((r) => r._type === 'EXECVE');
      const isComplete =
        flushAll ||
        (hasSyscall && hasExecve) ||
        group.recs.some((r) => r._type === 'PROCTITLE') ||
        (!touchedKeys.has(key) && now - group.touchedAt > 800);

      if (isComplete) {
        const ev = buildEventFromGroup(
          key,
          group.recs,
          group.lines,
          this.pidToComm,
          this.seq++,
          host,
          provenance
        );
        if (ev) ready.push(ev);
        this.pendingGroups.delete(key);
      }
    }

    // Cap pending buffer memory to prevent unbounded growth on malformed streams
    if (this.pendingGroups.size > 512) {
      const oldestKeys = Array.from(this.pendingGroups.keys()).slice(0, this.pendingGroups.size - 256);
      for (const k of oldestKeys) this.pendingGroups.delete(k);
    }

    return ready;
  }

  public reset(): void {
    this.pendingGroups.clear();
    this.pidToComm.clear();
    this.seq = 0;
  }
}

/**
 * Normalizes legacy Linux synthetic JSON benchmark datasets (quarantined as SYNTHETIC).
 * Strictly filters to Linux records only; ground-truth is quarantined under _legacy_ground_truth.
 */
export function normalizeLegacySyntheticLinuxEvents(rawItems: Record<string, any>[]): AuditdEvent[] {
  if (!Array.isArray(rawItems) || rawItems.length === 0) return [];

  const events: AuditdEvent[] = [];
  let seq = 0;

  for (const ev of rawItems) {
    const osType = String(ev.os_type || 'linux').toLowerCase();
    if (osType !== 'linux') continue;

    const uid = resolveIntId(ev.uid, 1000);
    const euid = resolveIntId(ev.euid, uid);
    const gid = resolveIntId(ev.gid, uid);
    const pid = resolveIntId(ev.process_id ?? ev.pid, 1000 + seq);
    const ppid = resolveIntId(ev.parent_process_id ?? ev.ppid, 1);

    events.push({
      event_id: String(ev.event_id || makeEventId('syn', seq)),
      timestamp: String(ev.timestamp || new Date().toISOString()),
      host: String(ev.host || 'srv-linux-synthetic'),
      pid,
      ppid,
      uid,
      euid,
      gid,
      session_id: String(ev.session_id || 'audit_ses_syn'),
      binary: String(ev.process_name || ev.binary || 'unknown'),
      binary_path: String(ev.process_path || ev.binary_path || ''),
      parent_binary: String(ev.parent_process_name || ev.parent_binary || 'unknown'),
      command_line: String(ev.command_line || ''),
      cwd: String(ev.cwd || ''),
      syscall: String(ev.syscall || 'execve'),
      success: String(ev.success || 'yes'),
      key: String(ev.key || ''),
      user: String(ev.user || (uid === 0 ? 'root' : 'ubuntu')),
      file_touches: Array.isArray(ev.file_touches) ? ev.file_touches.map(String) : [],
      source_provenance: 'SYNTHETIC',
      raw_event: String(ev.raw_event || ''),
      _legacy_ground_truth: {
        label: String(ev.label || 'benign').toLowerCase() === 'benign' ? 'benign' : 'attack',
        tier: resolveIntId(ev.tier, 0),
        technique: String(ev.technique || 'Unknown'),
        mitre_id: String(ev.mitre_technique_id || ev.mitre_id || 'None'),
      },
    });
    seq++;
  }

  return events;
}

/**
 * Strips all ground-truth properties from an AuditdEvent copy before scoring or triage.
 */
export function stripGroundTruth(ev: AuditdEvent): AuditdEvent {
  const clean: AuditdEvent = {
    event_id: ev.event_id,
    audit_msg_id: ev.audit_msg_id,
    timestamp: ev.timestamp,
    host: ev.host,
    pid: ev.pid,
    ppid: ev.ppid,
    uid: ev.uid,
    euid: ev.euid,
    gid: ev.gid,
    session_id: ev.session_id,
    binary: ev.binary,
    binary_path: ev.binary_path,
    parent_binary: ev.parent_binary,
    command_line: ev.command_line,
    cwd: ev.cwd,
    syscall: ev.syscall,
    success: ev.success,
    key: ev.key,
    user: ev.user,
    file_touches: [...ev.file_touches],
    source_provenance: ev.source_provenance,
    raw_event: ev.raw_event,
  };
  return clean;
}

/**
 * Parses uploaded batch telemetry (raw Linux auditd .log, or quarantined legacy Linux JSON/NDJSON).
 */
export function parseUploadedAuditdOrLegacy(
  content: string,
  host = 'srv-linux-uploaded'
): { events: AuditdEvent[]; format: 'AUDITD_LOG' | 'LEGACY_SYNTHETIC_JSON' | 'EMPTY'; provenance: DataProvenance } {
  const trimmed = (content || '').trim();
  if (!trimmed) {
    return { events: [], format: 'EMPTY', provenance: 'REAL_AUDITD' };
  }

  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      const arr = Array.isArray(parsed) ? parsed : [parsed];
      return {
        events: normalizeLegacySyntheticLinuxEvents(arr),
        format: 'LEGACY_SYNTHETIC_JSON',
        provenance: 'SYNTHETIC',
      };
    } catch {
      const items: Record<string, any>[] = [];
      for (const line of trimmed.split(/\r?\n/)) {
        const l = line.trim();
        if (!l) continue;
        try {
          items.push(JSON.parse(l));
        } catch {
          // ignore malformed line
        }
      }
      if (items.length > 0) {
        return {
          events: normalizeLegacySyntheticLinuxEvents(items),
          format: 'LEGACY_SYNTHETIC_JSON',
          provenance: 'SYNTHETIC',
        };
      }
    }
  }

  return {
    events: parseAuditdLog(trimmed, host, 'REAL_AUDITD'),
    format: 'AUDITD_LOG',
    provenance: 'REAL_AUDITD',
  };
}
