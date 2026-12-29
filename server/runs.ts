import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  HISTOGRAM,
  type EventDetail,
  type EventPage,
  type EventRow,
  type RunSummary,
  type StoredLog,
  type TriageResponse,
} from '../src/api-types';
import { logDigest, parseAuditdLog } from '../src/core/auditd';
import { DETECTORS, type FrozenDetector } from '../src/core/bundle';
import {
  OPERATING_POINTS,
  PROVENANCE,
  toSessionStep,
  type DetectorId,
  type OperatingPoint,
  type ScoredEvent,
  type TriageMode,
} from '../src/core/types';
import { describeWindow } from '../src/core/window';
import { buildTriagePayload, triage } from '../src/triage';

const MAX_RUNS = 4;
const SESSION_STEPS = 15;

const DESCRIPTIONS: Record<string, string> = {
  'data/real/benign.log': 'Capture kit: benign activity and drift burst',
  'data/real/attacks.log': 'Capture kit: attack scenarios, unlabelled',
  'data/real/ubuntu_baseline_raw.log': 'Two-day Ubuntu baseline the frozen model was trained on',
  'data/real/pilot/pilot_capture.log': 'Early attack capture on the Ubuntu VM',
};

/** Every `.log` file under `data/real`. */
export function listLogs(root: string): StoredLog[] {
  const base = path.join(root, 'data', 'real');
  if (!fs.existsSync(base)) return [];
  return fs
    .readdirSync(base, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith('.log'))
    .map((entry) => {
      const file = path.join(entry.parentPath, entry.name);
      const id = path.relative(root, file).replaceAll('\\', '/');
      return {
        id,
        name: entry.name,
        provenance: PROVENANCE,
        size_bytes: fs.statSync(file).size,
        description: DESCRIPTIONS[id] ?? 'Captured log',
      };
    });
}

interface Run {
  scored: ScoredEvent[];
  /** Scores without a window, filled in as they are asked for. */
  alone: Map<number, ScoredEvent['scores']>;
  trainingEnds: number;
}

/**
 * Scored logs, kept on the server. The browser refers to an event by run and index, so it can
 * never submit its own score or telemetry to a triage engine.
 */
export class RunStore {
  private readonly runs = new Map<string, Run>();

  constructor(private readonly detector: FrozenDetector) {}

  score(name: string, text: string): RunSummary {
    const { detector } = this;
    const { events, stats } = parseAuditdLog(text);
    if (events.length === 0) {
      throw new Error('No execve events found. Export with "ausearch --raw", not the -i format.');
    }
    const scored = events.map(detector.scorer());
    const { training } = detector.bundle;
    const trainingEnds =
      logDigest(text) === training.source_sha256
        ? events.findIndex((e) => e.event_id === training.holdout_starts_at)
        : 0;
    const { thresholds } = detector.model();
    const perDetector = <T>(build: (d: DetectorId) => T) =>
      Object.fromEntries(DETECTORS.map((d) => [d, build(d)])) as Record<DetectorId, T>;
    const summary: RunSummary = {
      run_id: crypto.randomUUID(),
      name,
      provenance: PROVENANCE,
      bundle: { name: detector.name, sha256: detector.bundle.sha256 },
      lines: stats.lines,
      unparsed_lines: stats.unparsed_lines,
      failed_execs: stats.failed_execs,
      events: events.length,
      seen_in_training: trainingEnds,
      first_event: events[0].timestamp,
      last_event: events[events.length - 1].timestamp,
      thresholds,
      flagged: perDetector(
        (d) =>
          Object.fromEntries(
            OPERATING_POINTS.map((op) => [
              op,
              scored.filter((s) => s.scores[d] >= thresholds[d][op].threshold).length,
            ])
          ) as Record<OperatingPoint, number>
      ),
      histogram: perDetector((d) => {
        const bins = Array<number>(HISTOGRAM.bins).fill(0);
        for (const s of scored) {
          const bin = Math.floor((s.scores[d] - HISTOGRAM.from) / HISTOGRAM.step);
          bins[Math.min(HISTOGRAM.bins - 1, Math.max(0, bin))]++;
        }
        return bins;
      }),
    };
    this.runs.set(summary.run_id, { scored, alone: new Map(), trainingEnds });
    while (this.runs.size > MAX_RUNS) this.runs.delete(this.runs.keys().next().value!);
    return summary;
  }

  page(
    runId: string,
    query: {
      detector: DetectorId;
      operatingPoint: OperatingPoint;
      flaggedOnly: boolean;
      sort: 'score' | 'time';
      search: string;
      offset: number;
      limit: number;
    }
  ): EventPage {
    const run = this.find(runId);
    const { threshold } = this.detector.model().thresholds[query.detector][query.operatingPoint];
    const needle = query.search.toLowerCase();
    const indices = run.scored
      .map((_, i) => i)
      .filter((i) => {
        const s = run.scored[i];
        if (query.flaggedOnly && s.scores[query.detector] < threshold) return false;
        return !needle || s.event.command_line.toLowerCase().includes(needle);
      });
    if (query.sort === 'score') {
      indices.sort(
        (a, b) => run.scored[b].scores[query.detector] - run.scored[a].scores[query.detector]
      );
    }
    return {
      total: indices.length,
      caught_by_window: run.scored.filter(
        (s, i) =>
          s.scores[query.detector] >= threshold && this.alone(run, i)[query.detector] < threshold
      ).length,
      rows: indices.slice(query.offset, query.offset + query.limit).map((i) => this.row(run, i)),
    };
  }

  detail(runId: string, index: number): EventDetail {
    const run = this.find(runId);
    const scored = this.event(run, index);
    return {
      row: this.row(run, index),
      event: scored.event,
      window: describeWindow(this.detector, scored),
      exec_cues: scored.exec_cues,
      z_scores: this.detector.explain(scored, Infinity),
      session: run.scored
        .slice(0, index + 1)
        .filter((s) => s.event.session_id === scored.event.session_id)
        .slice(-SESSION_STEPS)
        .map((s) => toSessionStep(s.event)),
    };
  }

  async triage(
    runId: string,
    index: number,
    options: { detector: DetectorId; operatingPoint: OperatingPoint; mode: TriageMode }
  ): Promise<TriageResponse> {
    const run = this.find(runId);
    const { threshold } = this.detector.model().thresholds[options.detector][options.operatingPoint];
    const payload = buildTriagePayload(
      this.detector,
      this.event(run, index),
      options.detector,
      threshold
    );
    return { ...(await triage(payload, options.mode)), payload };
  }

  private find(runId: string): Run {
    const run = this.runs.get(runId);
    if (!run) throw new Error('That result has expired. Score the log again.');
    return run;
  }

  private event(run: Run, index: number): ScoredEvent {
    const scored = run.scored[index];
    if (!scored) throw new Error(`No event ${index} in this log.`);
    return scored;
  }

  private alone(run: Run, index: number): ScoredEvent['scores'] {
    let scores = run.alone.get(index);
    if (!scores) {
      scores = this.detector.scoreAlone(run.scored[index].event);
      run.alone.set(index, scores);
    }
    return scores;
  }

  private row(run: Run, index: number): EventRow {
    const { event, scores, window } = run.scored[index];
    return {
      index,
      event_id: event.event_id,
      timestamp: event.timestamp,
      session_id: event.session_id,
      uid: event.uid,
      euid: event.euid,
      binary: event.binary,
      parent_binary: event.parent_binary,
      command_line: event.command_line,
      scores,
      scores_alone: this.alone(run, index),
      window_binaries: window.map((e) => e.binary),
      seen_in_training: index < run.trainingEnds,
    };
  }
}
