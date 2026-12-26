import type { TelemetryEvent } from './types';

function makeId(prefix: string, idx: number): string {
  return `${prefix}-${idx}-${Math.abs((idx * 2654435761) >>> 0).toString(16)}`;
}

function parseAuditdTimestamp(tsStr: string): string {
  const trimmed = (tsStr || '').trim();
  if (!trimmed) return new Date().toISOString();

  // Epoch seconds (e.g. 1761234567.123)
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    const epochMs = Math.round(parseFloat(trimmed) * 1000);
    if (!Number.isNaN(epochMs)) {
      return new Date(epochMs).toISOString();
    }
  }

  // MM/DD/YYYY HH:MM:SS(.mmm) or YYYY-MM-DD HH:MM:SS(.mmm)
  const parsed = Date.parse(trimmed.includes('T') ? trimmed : `${trimmed.replace(' ', 'T')}Z`);
  if (!Number.isNaN(parsed)) {
    return new Date(parsed).toISOString();
  }

  return new Date().toISOString();
}

function parseKeyValuePairs(line: string): Record<string, string> {
  const kvs: Record<string, string> = {};
  const pattern = /([a-zA-Z0-9_]+)=(?:"([^"]*)"|([^\s]+))/g;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(line)) !== null) {
    const k = match[1];
    const v = match[2] !== undefined ? match[2] : match[3];
    kvs[k] = v;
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

function basenamePosixOrWin(filePath: string): string {
  const normalized = (filePath || '').replace(/\\/g, '/');
  const parts = normalized.split('/').filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1] : '';
}

function decodeHexIfPossible(hexStr: string): string {
  if (!/^[0-9a-fA-F]+$/.test(hexStr) || hexStr.length % 2 !== 0) {
    return hexStr;
  }
  try {
    const bytes: number[] = [];
    for (let i = 0; i < hexStr.length; i += 2) {
      bytes.push(parseInt(hexStr.slice(i, i + 2), 16));
    }
    const decoded = new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bytes));
    return decoded.replace(/\0/g, ' ').trim();
  } catch {
    return hexStr;
  }
}

function decodeAuditdArg(rawArg: string): string {
  // Real Linux auditd hex-encodes argv entries containing spaces or control bytes (no quotes)
  if (rawArg.length >= 2 && rawArg.length % 2 === 0 && /^[0-9A-F]+$/.test(rawArg)) {
    const decoded = decodeHexIfPossible(rawArg);
    if (/^[\x20-\x7E\t]+$/.test(decoded)) {
      return decoded;
    }
  }
  return rawArg;
}

/**
 * Parses raw Linux auditd logs (from ausearch or /var/log/audit/audit.log) into normalized TelemetryEvent records.
 */
export function parseAuditdLog(
  logText: string,
  host = 'srv-linux-live',
  assumeBenign = false
): TelemetryEvent[] {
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

  const provenance = assumeBenign
    ? 'real_auditd (known-benign baseline assumption)'
    : 'real_auditd';

  const events: TelemetryEvent[] = [];
  const pidToComm = new Map<number, string>();
  let seq = 0;

  // Sort correlated groups chronologically by raw timestamp / message ID
  const orderedEntries = Array.from(groups.entries()).sort((a, b) => {
    const aPrimary = a[1][0];
    const bPrimary = b[1][0];
    const aMs = Date.parse(parseAuditdTimestamp(aPrimary?._timestamp_raw || ''));
    const bMs = Date.parse(parseAuditdTimestamp(bPrimary?._timestamp_raw || ''));
    if (aMs !== bMs) return aMs - bMs;
    return Number(aPrimary?._msg_id || 0) - Number(bPrimary?._msg_id || 0);
  });

  for (const [groupKey, recList] of orderedEntries) {
    const syscallRec = recList.find((r) => r._type === 'SYSCALL');
    const execveRec = recList.find((r) => r._type === 'EXECVE');
    const proctitleRec = recList.find((r) => r._type === 'PROCTITLE');
    const cwdRec = recList.find((r) => r._type === 'CWD');
    const pathRecs = recList.filter((r) => r._type === 'PATH');

    if (!syscallRec && !execveRec) continue;

    const primary = (syscallRec || execveRec)!;
    const msgId = primary._msg_id || groupKey;
    const tsIso = parseAuditdTimestamp(primary._timestamp_raw || '');

    const pid = resolveIntId(primary.pid, 1000);
    const ppid = resolveIntId(primary.ppid, 1);
    const uid = resolveIntId(primary.uid, 1000);
    const euid = resolveIntId(primary.euid, uid);
    const gid = resolveIntId(primary.gid, uid);
    const user = primary.auid || primary.uid || (uid === 0 ? 'root' : 'ubuntu');
    let comm = primary.comm || '';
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
      commandLine = comm;
    }

    if (!comm && exe) {
      comm = basenamePosixOrWin(exe);
    }

    const resolvedComm = comm || 'unknown';
    const parentComm = pidToComm.get(ppid) || 'unknown';
    if (pid > 0 && resolvedComm !== 'unknown') {
      pidToComm.set(pid, resolvedComm);
    }

    const fileTouches: string[] = [];
    for (const pr of pathRecs) {
      const pName = pr.name;
      if (pName && !fileTouches.includes(pName)) {
        fileTouches.push(pName);
      }
    }

    const cwd = cwdRec?.cwd || '';
    const sessionNum = primary.ses || '1';
    const sessionId = `audit_ses_${sessionNum}`;

    events.push({
      event_id: makeId('audit', seq++),
      audit_msg_id: msgId,
      timestamp: tsIso,
      source: 'auditd',
      source_provenance: provenance,
      os_type: 'linux',
      host,
      session_id: sessionId,
      process_name: resolvedComm,
      process_path: exe,
      process_id: pid,
      parent_process_name: parentComm,
      parent_process_path: '',
      parent_process_id: ppid,
      command_line: commandLine,
      cwd,
      syscall: primary.syscall || 'execve',
      success: primary.success || 'yes',
      key: primary.key || '',
      user: String(user),
      uid,
      gid,
      euid,
      integrity_level: 'None',
      file_touches: fileTouches,
      label: assumeBenign ? 'benign' : 'unknown',
      tier: 0,
      technique: assumeBenign ? 'Benign Baseline Activity' : 'Real Ingested Telemetry',
      mitre_technique_id: 'None',
      raw_event: (rawLogs.get(groupKey) || []).join('\n'),
    });
  }

  return events;
}

function flattenSysmonRecord(rawRec: Record<string, any>): Record<string, any> {
  const flat: Record<string, any> = { ...rawRec };

  if (flat.Event && typeof flat.Event === 'object') {
    const inner = flat.Event;
    delete flat.Event;
    Object.assign(flat, inner);
  }

  if (flat.System && typeof flat.System === 'object') {
    const sysBlock = flat.System;
    if (sysBlock.EventID !== undefined) {
      flat.EventID = typeof sysBlock.EventID === 'object' ? sysBlock.EventID['#text'] : sysBlock.EventID;
    }
    if (sysBlock.Computer !== undefined) {
      flat.Computer = sysBlock.Computer;
    }
    if (sysBlock.TimeCreated !== undefined) {
      flat.UtcTime =
        typeof sysBlock.TimeCreated === 'object'
          ? sysBlock.TimeCreated['@SystemTime']
          : sysBlock.TimeCreated;
    }
  }

  if (flat.EventData) {
    const ed = flat.EventData;
    if (Array.isArray(ed)) {
      for (const item of ed) {
        if (item && typeof item === 'object' && '@Name' in item) {
          flat[item['@Name']] = item['#text'] ?? '';
        }
      }
    } else if (typeof ed === 'object') {
      if (Array.isArray(ed.Data)) {
        for (const item of ed.Data) {
          if (item && typeof item === 'object' && '@Name' in item) {
            flat[item['@Name']] = item['#text'] ?? '';
          }
        }
      } else {
        Object.assign(flat, ed);
      }
    }
  }

  return flat;
}

function parseSysmonTimestamp(tsStr: unknown): string {
  if (!tsStr) return new Date().toISOString();
  const s = String(tsStr).trim();
  const normalized = s.includes('T') ? s : `${s.replace(' ', 'T')}Z`;
  const parsed = Date.parse(normalized);
  if (!Number.isNaN(parsed)) {
    return new Date(parsed).toISOString();
  }
  return new Date().toISOString();
}

/**
 * Parses Windows Sysmon JSON records (EventID 1 Process Creation & EventID 11 File Creation).
 */
export function parseSysmonRecords(
  rawItems: Record<string, any>[],
  hostDefault = 'WIN-EDR-LAB01',
  assumeBenign = false
): TelemetryEvent[] {
  const provenance = assumeBenign
    ? 'real_sysmon (known-benign baseline assumption)'
    : 'real_sysmon';

  const events: TelemetryEvent[] = [];
  let seq = 0;

  for (const rawRec of rawItems) {
    const flat = flattenSysmonRecord(rawRec);
    const eventIdInt = resolveIntId(flat.EventID ?? flat.event_id ?? flat.Id ?? 1, 1);
    if (eventIdInt !== 1 && eventIdInt !== 11) continue;

    const tsIso = parseSysmonTimestamp(flat.UtcTime || flat.TimeCreated || flat.timestamp);
    const host = String(flat.Computer || flat.host || hostDefault);
    const userStr = String(flat.User || flat.user || 'CORP\\User');
    const userUpper = userStr.toUpperCase();
    const integrity = String(flat.IntegrityLevel || flat.integrity_level || 'Medium');

    const isAdminOrSystem =
      userUpper.includes('SYSTEM') ||
      userUpper.includes('ADMINISTRATOR') ||
      integrity === 'High' ||
      integrity === 'System';
    const uid = isAdminOrSystem ? 0 : 1000;
    const gid = uid;
    const euid = uid;
    const pid = resolveIntId(flat.ProcessId ?? flat.process_id, 1000);
    const label = assumeBenign ? 'benign' : String(flat.label || 'unknown');
    const tier = resolveIntId(flat.tier, 0);
    const sessId = String(flat.session_id || `win_ses_${userStr.replace(/\\/g, '_')}`);

    if (eventIdInt === 1) {
      const image = String(flat.Image || flat.process_path || flat.exe || '');
      const cmdline = String(flat.CommandLine || flat.command_line || image);
      const parentImage = String(flat.ParentImage || flat.parent_process_path || '');
      const ppid = resolveIntId(flat.ParentProcessId ?? flat.parent_process_id, 1);
      const cwd = String(flat.CurrentDirectory || flat.cwd || '');
      const procName = image ? basenamePosixOrWin(image) : String(flat.process_name || 'unknown.exe');
      const parentProcName = parentImage
        ? basenamePosixOrWin(parentImage)
        : String(flat.parent_process_name || 'unknown.exe');

      const fileTouches: string[] = Array.isArray(flat.file_touches) ? [...flat.file_touches] : [];
      if (fileTouches.length === 0 && (cmdline.includes('\\') || cmdline.includes('/'))) {
        const tokens = cmdline.split(/\s+/);
        for (const tok of tokens.slice(1)) {
          if ((tok.includes('\\') || tok.includes('/')) && !tok.startsWith('-') && !tok.startsWith('/')) {
            fileTouches.push(tok.replace(/^["']|["']$/g, ''));
          }
        }
      }

      events.push({
        event_id: String(flat.ProcessGuid || makeId('sysmon', seq++)),
        sysmon_event_id: 1,
        timestamp: tsIso,
        source: 'sysmon',
        source_provenance: provenance,
        os_type: 'windows',
        host,
        session_id: sessId,
        process_name: procName,
        process_path: image,
        process_id: pid,
        parent_process_name: parentProcName,
        parent_process_path: parentImage,
        parent_process_id: ppid,
        command_line: cmdline,
        cwd,
        syscall: 'ProcessCreate',
        success: 'yes',
        key: 'process_creation',
        user: userStr,
        uid,
        gid,
        euid,
        integrity_level: integrity,
        file_touches: fileTouches,
        label,
        tier,
        technique: String(
          flat.technique || (assumeBenign ? 'Benign Windows Baseline Activity' : 'Sysmon Process Creation')
        ),
        mitre_technique_id: String(flat.mitre_technique_id || flat.mitre_id || 'None'),
        raw_event: JSON.stringify(rawRec),
      });
    } else {
      const image = String(flat.Image || flat.process_path || '');
      const targetFile = String(flat.TargetFilename || flat.target_filename || '');
      const procName = image ? basenamePosixOrWin(image) : 'unknown.exe';
      const cmdline = String(flat.CommandLine || `${procName} -> ${targetFile}`);
      const fileTouches = targetFile ? [targetFile] : [];

      events.push({
        event_id: String(flat.ProcessGuid || makeId('sysmon11', seq++)),
        sysmon_event_id: 11,
        timestamp: tsIso,
        source: 'sysmon',
        source_provenance: provenance,
        os_type: 'windows',
        host,
        session_id: sessId,
        process_name: procName,
        process_path: image,
        process_id: pid,
        parent_process_name: 'unknown.exe',
        parent_process_path: '',
        parent_process_id: 1,
        command_line: cmdline,
        cwd: '',
        syscall: 'FileCreate',
        success: 'yes',
        key: 'file_creation',
        user: userStr,
        uid,
        gid,
        euid,
        integrity_level: integrity,
        file_touches: fileTouches,
        label,
        tier,
        technique: String(flat.technique || 'Sysmon File Creation'),
        mitre_technique_id: String(flat.mitre_technique_id || flat.mitre_id || 'T1105'),
        raw_event: JSON.stringify(rawRec),
      });
    }
  }

  return events;
}

/**
 * Normalizes synthetic benchmark JSON datasets (or auto-detects raw Windows Sysmon JSON arrays).
 */
export function normalizeSyntheticEvents(rawItems: Record<string, any>[]): TelemetryEvent[] {
  if (!Array.isArray(rawItems) || rawItems.length === 0) return [];

  const first = rawItems[0];
  if (
    first &&
    typeof first === 'object' &&
    ('EventID' in first || 'Image' in first || 'EventData' in first || 'Event' in first) &&
    !('process_name' in first)
  ) {
    return parseSysmonRecords(rawItems);
  }

  return rawItems.map((ev, idx) => ({
    event_id: String(ev.event_id || makeId('syn', idx)),
    timestamp: String(ev.timestamp || new Date().toISOString()),
    source: String(ev.source || 'auditd'),
    source_provenance: 'synthetic',
    os_type: String(ev.os_type || 'linux'),
    host: String(ev.host || 'srv-linux-prod01'),
    session_id: String(ev.session_id || 'default_sess'),
    process_name: String(ev.process_name || 'unknown'),
    process_path: String(ev.process_path || ''),
    process_id: resolveIntId(ev.process_id, 1000),
    parent_process_name: String(ev.parent_process_name || 'unknown'),
    parent_process_path: String(ev.parent_process_path || ''),
    parent_process_id: resolveIntId(ev.parent_process_id, 1),
    command_line: String(ev.command_line || ''),
    cwd: String(ev.cwd || ''),
    syscall: String(ev.syscall || 'execve'),
    success: String(ev.success || 'yes'),
    key: String(ev.key || ''),
    user: String(ev.user || 'unknown'),
    uid: resolveIntId(ev.uid, 1000),
    gid: resolveIntId(ev.gid, 1000),
    euid: resolveIntId(ev.euid, resolveIntId(ev.uid, 1000)),
    integrity_level: String(ev.integrity_level || 'None'),
    file_touches: Array.isArray(ev.file_touches) ? ev.file_touches.map(String) : [],
    label: String(ev.label || 'unknown'),
    tier: resolveIntId(ev.tier, 0),
    technique: String(ev.technique || 'Unknown'),
    mitre_technique_id: String(ev.mitre_technique_id || 'None'),
    raw_event: String(ev.raw_event || ''),
  }));
}

/**
 * Parses uploaded text content — supports raw Linux auditd logs as well as JSON/NDJSON Sysmon or synthetic files.
 */
export function parseUploadedTelemetry(content: string): { events: TelemetryEvent[]; format: string } {
  const trimmed = (content || '').trim();
  if (!trimmed) return { events: [], format: 'empty' };

  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      const arr = Array.isArray(parsed) ? parsed : [parsed];
      return { events: normalizeSyntheticEvents(arr), format: 'JSON' };
    } catch {
      // Try NDJSON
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
        return { events: normalizeSyntheticEvents(items), format: 'NDJSON' };
      }
    }
  }

  return { events: parseAuditdLog(trimmed, 'srv-linux-uploaded', false), format: 'AUDITD LOG' };
}
