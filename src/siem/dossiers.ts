import fs from 'node:fs';
import readline from 'node:readline';
import type { DeliveryRecord, FeatureDeviation, SessionStep, SiemAlert } from '../core/types';
import type { WindowView } from '../core/window';

/** An alert with everything the dashboard shows beside it. Only the alert itself goes to the SIEM. */
export interface AlertDossier {
  alert: SiemAlert;
  window: WindowView;
  /** Commands from the alert's session, oldest first, ending with the flagged one. */
  session: SessionStep[];
  /** Every model feature, most unusual first. The alert carries only the top few. */
  z_scores: FeatureDeviation[];
}

/** Enough for the last 500 alerts many times over, so a restart never reads a huge file. */
const TAIL_BYTES = 32 * 1024 * 1024;

function parseLine<T>(line: string): T | null {
  try {
    return JSON.parse(line) as T;
  } catch {
    return null; // A line cut short by a crash, or by starting in the middle of the file.
  }
}

function tail<T>(file: string): T[] {
  if (!fs.existsSync(file)) return [];
  const handle = fs.openSync(file, 'r');
  try {
    const { size } = fs.fstatSync(handle);
    const length = Math.min(size, TAIL_BYTES);
    const buffer = Buffer.alloc(length);
    fs.readSync(handle, buffer, 0, length, size - length);
    return buffer
      .toString('utf8')
      .split('\n')
      .flatMap((line) => parseLine<T>(line) ?? []);
  } finally {
    fs.closeSync(handle);
  }
}

/** Ends a line that a crash cut short, so the next record starts on its own line. */
export function endLastLine(file: string): void {
  if (!fs.existsSync(file)) return;
  const handle = fs.openSync(file, 'r+');
  try {
    const { size } = fs.fstatSync(handle);
    const last = Buffer.alloc(1);
    if (size > 0 && fs.readSync(handle, last, 0, 1, size - 1) && last[0] !== 0x0a) {
      fs.writeSync(handle, '\n', size);
    }
  } finally {
    fs.closeSync(handle);
  }
}

/** Alert dossiers on disk, so a link from the SIEM still opens after a restart. */
export class DossierStore {
  constructor(
    private readonly file: string,
    private readonly deliveryFile: string
  ) {}

  append(dossier: AlertDossier): void {
    fs.appendFileSync(this.file, `${JSON.stringify(dossier)}\n`);
  }

  /** Hides everything so far from the live list. The dossiers stay on disk and stay linkable. */
  markCleared(): void {
    if (fs.existsSync(this.file)) {
      fs.appendFileSync(this.file, `${JSON.stringify({ cleared_at: new Date().toISOString() })}\n`);
    }
  }

  /** The latest dossiers since the list was last cleared, newest first. */
  recent(limit: number): AlertDossier[] {
    const lines = tail<AlertDossier | { cleared_at: string }>(this.file);
    const since = lines.findLastIndex((l) => 'cleared_at' in l);
    return lines
      .slice(since + 1)
      .filter((l): l is AlertDossier => 'alert' in l)
      .slice(-limit)
      .reverse();
  }

  deliveries(): DeliveryRecord[] {
    return tail<DeliveryRecord>(this.deliveryFile);
  }

  async find(alertId: string): Promise<AlertDossier | null> {
    if (!fs.existsSync(this.file)) return null;
    const input = fs.createReadStream(this.file);
    try {
      for await (const line of readline.createInterface({ input })) {
        if (!line.includes(alertId)) continue;
        const dossier = parseLine<AlertDossier>(line);
        if (dossier?.alert?.alert_id === alertId) return dossier;
      }
      return null;
    } finally {
      input.destroy();
    }
  }
}
