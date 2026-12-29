import { setTimeout as sleep } from 'node:timers/promises';

export interface ReplayOptions {
  /** 1 = as recorded, 10 = ten times faster. */
  speed: number;
  /** Longest pause between commands, in seconds, after speed is applied. */
  maxGapSeconds?: number;
  signal?: AbortSignal;
  onProgress?: (sent: number, total: number) => void;
}

const EPOCH = /msg=audit\((\d+\.\d+):/;
/** Lines closer together than this travel in one request, as they would from the VM shipper. */
const SAME_BURST_SECONDS = 0.05;

/** Splits a raw log into bursts, each with the recorded time at which it started. */
export function toBursts(text: string): Array<{ at: number; lines: string[] }> {
  const bursts: Array<{ at: number; lines: string[] }> = [];
  for (const line of text.split('\n')) {
    const epoch = Number(EPOCH.exec(line)?.[1]);
    if (!epoch) continue;
    const current = bursts[bursts.length - 1];
    if (current && epoch - current.at < SAME_BURST_SECONDS) current.lines.push(line);
    else bursts.push({ at: epoch, lines: [line] });
  }
  return bursts;
}

/** Sends the original, unmodified lines with their recorded pacing. Returns the lines sent. */
export async function replayLog(
  text: string,
  send: (lines: string) => Promise<unknown>,
  options: ReplayOptions
): Promise<number> {
  const bursts = toBursts(text);
  const total = bursts.reduce((sum, b) => sum + b.lines.length, 0);
  const maxGap = options.maxGapSeconds ?? 2;
  let sent = 0;
  for (let i = 0; i < bursts.length; i++) {
    if (options.signal?.aborted) break;
    if (i > 0) {
      const gap = Math.min((bursts[i].at - bursts[i - 1].at) / options.speed, maxGap);
      if (gap > 0.001) {
        await sleep(gap * 1000, undefined, { signal: options.signal }).catch(() => undefined);
        if (options.signal?.aborted) break;
      }
    }
    await send(bursts[i].lines.join('\n'));
    sent += bursts[i].lines.length;
    options.onProgress?.(sent, total);
  }
  return sent;
}
