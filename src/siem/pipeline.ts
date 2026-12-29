import fs from 'node:fs';
import path from 'node:path';
import { AuditdCorrelator } from '../core/auditd';
import type { FrozenDetector } from '../core/bundle';
import { DEFAULT_SCORING, toSessionStep } from '../core/types';
import type {
  AuditEvent,
  DeliveryRecord,
  ScoredEvent,
  Scoring,
  SessionStep,
  SiemAlert,
  TriageMode,
} from '../core/types';
import { describeWindow, type WindowView } from '../core/window';
import { createAlert } from './alert';
import { DossierStore, endLastLine, type AlertDossier } from './dossiers';
import { deliverWebhook } from './webhook';

const KEEP_IN_MEMORY = 500;
/** A half-received audit event is completed after this long without new lines. */
const IDLE_FLUSH_MS = 1500;
const MAX_STREAMS = 256;
/** Session history kept for the analyst view. The model itself only sees its own window. */
const MAX_SESSIONS = 1024;
const SESSION_STEPS = 15;

export interface LiveSettings extends Scoring {
  triage: TriageMode;
}

export interface LiveStats {
  lines: number;
  events: number;
  alerts: number;
  /** Alerts whose command would have stayed below the threshold on its own. */
  caught_by_window: number;
  hosts: number;
}

export interface IngestResult {
  lines: number;
  events: number;
  /** Lines received whose audit event is still waiting for its last record. */
  pending_events: number;
  alerts: SiemAlert[];
}

export type LiveMessage =
  | { type: 'alert'; alert: SiemAlert; window: WindowView }
  | { type: 'delivery'; delivery: DeliveryRecord }
  | { type: 'stats'; stats: LiveStats }
  | { type: 'settings'; settings: LiveSettings }
  | { type: 'cleared' };

interface HostStream {
  correlator: AuditdCorrelator;
  score: (event: AuditEvent) => ScoredEvent;
  sessions: Map<string, SessionStep[]>;
}

function caughtByWindow({ alert: { detection }, window }: AlertDossier): boolean {
  return window.alone[detection.detector] < detection.threshold;
}

/**
 * Raw auditd lines in, SIEM alerts out. Each host keeps its own correlator and session windows.
 * Requests are processed one at a time so commands are always scored in arrival order.
 */
export class LivePipeline {
  readonly alertsFile: string;
  readonly deliveryFile: string;
  settings: LiveSettings = { ...DEFAULT_SCORING, triage: 'offline' };
  webhookUrl = process.env.SIEM_WEBHOOK_URL?.trim() ?? '';

  private readonly streams = new Map<string, HostStream>();
  private readonly listeners = new Set<(message: LiveMessage) => void>();
  private readonly store: DossierStore;
  /** Newest first. */
  private readonly alerts: AlertDossier[];
  private readonly deliveries = new Map<string, DeliveryRecord>();
  private readonly totals = { lines: 0, events: 0, alerts: 0, caught_by_window: 0 };
  private queue: Promise<unknown> = Promise.resolve();
  private idleTimer?: NodeJS.Timeout;

  constructor(
    readonly detector: FrozenDetector,
    dataDir: string,
    private readonly consoleUrl?: string
  ) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.alertsFile = path.join(dataDir, 'siem_alerts.json');
    this.deliveryFile = path.join(dataDir, 'siem_delivery_log.json');
    const dossierFile = path.join(dataDir, 'alert_dossiers.json');
    [this.alertsFile, this.deliveryFile, dossierFile].forEach(endLastLine);
    this.store = new DossierStore(dossierFile, this.deliveryFile);
    this.alerts = this.store.recent(KEEP_IN_MEMORY);
    const known = new Set(this.alerts.map((d) => d.alert.alert_id));
    for (const delivery of this.store.deliveries()) {
      if (known.has(delivery.alert_id)) this.deliveries.set(delivery.alert_id, delivery);
    }
    this.totals.alerts = this.alerts.length;
    this.totals.caught_by_window = this.alerts.filter(caughtByWindow).length;
  }

  ingest(text: string, host: string): Promise<IngestResult> {
    return this.enqueue(async () => {
      const stream = this.streamFor(host);
      const lines = text.split('\n').filter((l) => l.trim());
      this.totals.lines += lines.length;
      const events = lines.flatMap((line) => stream.correlator.push(line));
      const alerts = await this.process(stream, events);
      this.scheduleIdleFlush();
      return {
        lines: lines.length,
        events: events.length,
        pending_events: stream.correlator.pending,
        alerts,
      };
    });
  }

  /** Completes any half-received events now, instead of waiting for the idle timer. */
  flush(): Promise<SiemAlert[]> {
    clearTimeout(this.idleTimer);
    return this.enqueue(async () => {
      const alerts: SiemAlert[] = [];
      for (const stream of this.streams.values()) {
        alerts.push(...(await this.process(stream, stream.correlator.flush())));
      }
      return alerts;
    });
  }

  subscribe(listener: (message: LiveMessage) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  updateSettings(next: LiveSettings): void {
    this.settings = next;
    this.publish({ type: 'settings', settings: next });
  }

  recent(limit = 100): Array<{ alert: SiemAlert; window: WindowView; delivery?: DeliveryRecord }> {
    return this.alerts
      .slice(0, limit)
      .map(({ alert, window }) => ({ alert, window, delivery: this.deliveries.get(alert.alert_id) }));
  }

  /** One alert with its full evidence, from memory or from disk however old it is. */
  async dossier(alertId: string): Promise<AlertDossier | null> {
    return this.alerts.find((d) => d.alert.alert_id === alertId) ?? this.store.find(alertId);
  }

  stats(): LiveStats {
    return { ...this.totals, hosts: this.streams.size };
  }

  /** Empties the live list and the windows. The files are a record and keep every alert. */
  clear(): Promise<void> {
    return this.enqueue(async () => {
      this.store.markCleared();
      this.alerts.length = 0;
      this.deliveries.clear();
      this.streams.clear();
      Object.assign(this.totals, { lines: 0, events: 0, alerts: 0, caught_by_window: 0 });
      this.publish({ type: 'cleared' });
      this.publish({ type: 'stats', stats: this.stats() });
    });
  }

  close(): void {
    clearTimeout(this.idleTimer);
    this.listeners.clear();
  }

  private enqueue<T>(work: () => Promise<T>): Promise<T> {
    const run = this.queue.then(work);
    this.queue = run.catch(() => undefined);
    return run;
  }

  private streamFor(host: string): HostStream {
    let stream = this.streams.get(host);
    if (!stream) {
      stream = {
        correlator: new AuditdCorrelator(host),
        score: this.detector.scorer(),
        sessions: new Map(),
      };
      this.streams.set(host, stream);
      if (this.streams.size > MAX_STREAMS) {
        this.streams.delete(this.streams.keys().next().value!);
      }
    }
    return stream;
  }

  private async process(stream: HostStream, events: AuditEvent[]): Promise<SiemAlert[]> {
    const { detector, operating_point, triage } = this.settings;
    const { threshold } = this.detector.model().thresholds[detector][operating_point];
    const emitted: SiemAlert[] = [];
    for (const event of events) {
      const scored = stream.score(event);
      this.totals.events++;
      const session = [
        ...(stream.sessions.get(event.session_id) ?? []),
        toSessionStep(event),
      ].slice(-SESSION_STEPS);
      stream.sessions.delete(event.session_id);
      stream.sessions.set(event.session_id, session);
      if (stream.sessions.size > MAX_SESSIONS) {
        stream.sessions.delete(stream.sessions.keys().next().value!);
      }
      if (scored.scores[detector] < threshold) continue;
      const alert = await createAlert(this.detector, scored, {
        detectorId: detector,
        operatingPoint: operating_point,
        triageMode: triage,
        consoleUrl: this.consoleUrl,
      });
      const window = describeWindow(this.detector, scored);
      this.emit({ alert, window, session, z_scores: this.detector.explain(scored, Infinity) });
      emitted.push(alert);
    }
    if (events.length > 0) this.publish({ type: 'stats', stats: this.stats() });
    return emitted;
  }

  private emit(dossier: AlertDossier): void {
    const { alert, window } = dossier;
    let ndjson: DeliveryRecord['ndjson'] = 'written';
    try {
      fs.appendFileSync(this.alertsFile, `${JSON.stringify(alert)}\n`);
    } catch (error) {
      ndjson = 'failed';
      console.error('[siem] could not append alert:', error);
    }
    try {
      this.store.append(dossier);
    } catch (error) {
      console.error('[siem] could not save the alert evidence:', error);
    }
    this.totals.alerts++;
    if (caughtByWindow(dossier)) this.totals.caught_by_window++;
    this.alerts.unshift(dossier);
    for (const dropped of this.alerts.splice(KEEP_IN_MEMORY)) {
      this.deliveries.delete(dropped.alert.alert_id);
    }
    this.publish({ type: 'alert', alert, window });
    // The file write above is the guaranteed path. A slow webhook must never hold up detection.
    void deliverWebhook(this.webhookUrl, alert).then(({ status, detail }) => {
      const delivery: DeliveryRecord = {
        alert_id: alert.alert_id,
        at: new Date().toISOString(),
        ndjson,
        webhook: status,
        ...(detail && { detail }),
      };
      this.deliveries.set(alert.alert_id, delivery);
      fs.appendFile(this.deliveryFile, `${JSON.stringify(delivery)}\n`, () => undefined);
      this.publish({ type: 'delivery', delivery });
    });
  }

  private scheduleIdleFlush(): void {
    clearTimeout(this.idleTimer);
    if ([...this.streams.values()].every((s) => s.correlator.pending === 0)) return;
    this.idleTimer = setTimeout(() => void this.flush(), IDLE_FLUSH_MS);
    this.idleTimer.unref();
  }

  private publish(message: LiveMessage): void {
    for (const listener of this.listeners) listener(message);
  }
}
