import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import type { Response } from 'express';
import { AuditdStreamCorrelator, stripGroundTruth } from '../core/auditdParser';
import type { LoadedFrozenBundle } from '../core/bundle';
import { buildSanitizedAnomalyPayload, getThresholdForOperatingPoint } from '../core/detectors';
import type {
  AuditdEvent,
  DataProvenance,
  DetectorType,
  OperatingPointKey,
  SiemAlertV1,
  TriageMode,
  WebhookConfig,
  WebhookDeliveryRecord,
} from '../core/types';
import { runOfflineMitreTriage, runSocTriage } from '../triage';

const DATA_DIR = path.join(process.cwd(), 'data');
export const SIEM_ALERTS_LOG_PATH = path.join(DATA_DIR, 'siem_alerts.json');

/**
 * Validates outbound SIEM webhook URLs to prevent Server-Side Request Forgery (SSRF).
 * Restricts scheme to http:/https: and blocks loopback, link-local/metadata, and RFC-1918 private IPs.
 */
export function validateWebhookUrl(rawUrl: string): { valid: boolean; reason?: string; parsed?: URL } {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) return { valid: false, reason: 'Webhook URL is empty.' };

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, reason: 'Invalid URL format.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, reason: 'Only http: and https: schemes are permitted.' };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return { valid: false, reason: 'Missing host.' };

  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host === 'metadata.google.internal' ||
    host === '0.0.0.0' ||
    host === '::' ||
    host === '::1'
  ) {
    return { valid: false, reason: 'Loopback, link-local, and metadata hosts are blocked (SSRF protection).' };
  }

  const ipVersion = net.isIP(host);
  if (ipVersion === 4) {
    const parts = host.split('.').map(Number);
    const [a, b] = parts;
    if (
      a === 127 ||
      a === 0 ||
      a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return { valid: false, reason: 'Private, loopback, and cloud-metadata IPv4 ranges are blocked (SSRF protection).' };
    }
  } else if (ipVersion === 6) {
    if (
      host === '::1' ||
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      host.startsWith('fe80') ||
      host.startsWith('::ffff:127.') ||
      host.startsWith('::ffff:10.') ||
      host.startsWith('::ffff:192.168.') ||
      host.startsWith('::ffff:169.254.')
    ) {
      return { valid: false, reason: 'Private or loopback IPv6 ranges are blocked (SSRF protection).' };
    }
  }

  return { valid: true, parsed };
}

export interface LiveIngestOptions {
  host?: string;
  provenance?: DataProvenance;
  detector?: DetectorType;
  operatingPoint?: OperatingPointKey;
  triageMode?: TriageMode;
  flush?: boolean;
  emitAllForDemo?: boolean;
}

export interface LiveIngestResult {
  events_correlated: number;
  events_scored: number;
  alerts_emitted: number;
  alerts: SiemAlertV1[];
  last_score?: number;
  detector: DetectorType;
  operating_point: OperatingPointKey;
  threshold_used: number;
}

export class SiemAlertForwarder {
  private correlator = new AuditdStreamCorrelator();
  private sessionBuffers = new Map<string, AuditdEvent[]>();
  private sseClients = new Set<Response>();
  private recentAlerts: SiemAlertV1[] = [];
  private deliveryLog: WebhookDeliveryRecord[] = [];
  private offlineQueue: SiemAlertV1[] = [];
  private eventsProcessedCount = 0;
  private webhookConfig: WebhookConfig = {
    enabled: false,
    url: process.env.SIEM_WEBHOOK_URL || '',
    timeout_ms: 4000,
    max_retries: 1,
  };

  constructor() {
    this.ensureLogDir();
    if (this.webhookConfig.url) {
      const check = validateWebhookUrl(this.webhookConfig.url);
      if (check.valid) this.webhookConfig.enabled = true;
    }
    this.loadExistingTail();
  }

  private ensureLogDir(): void {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    if (!fs.existsSync(SIEM_ALERTS_LOG_PATH)) {
      fs.writeFileSync(SIEM_ALERTS_LOG_PATH, '', 'utf-8');
    }
  }

  private loadExistingTail(): void {
    try {
      if (!fs.existsSync(SIEM_ALERTS_LOG_PATH)) return;
      const content = fs.readFileSync(SIEM_ALERTS_LOG_PATH, 'utf-8').trim();
      if (!content) return;
      const lines = content.split(/\r?\n/).slice(-100);
      for (const line of lines) {
        try {
          const parsed = JSON.parse(line) as SiemAlertV1;
          if (parsed && parsed.schema === 'lolbin_privesc_alert_v1') {
            this.recentAlerts.unshift(parsed);
          }
        } catch {
          // ignore malformed line
        }
      }
      this.recentAlerts = this.recentAlerts.slice(0, 200);
    } catch {
      // ignore read errors on startup
    }
  }

  public getStats(): {
    events_processed: number;
    alerts_emitted: number;
    sse_subscribers: number;
    offline_queue_count: number;
    active_sessions: number;
  } {
    return {
      events_processed: this.eventsProcessedCount,
      alerts_emitted: this.recentAlerts.length,
      sse_subscribers: this.sseClients.size,
      offline_queue_count: this.offlineQueue.length,
      active_sessions: this.sessionBuffers.size,
    };
  }

  public getWebhookConfig(): WebhookConfig {
    return { ...this.webhookConfig };
  }

  public setWebhookConfig(next: Partial<WebhookConfig>): { ok: boolean; config: WebhookConfig; error?: string } {
    const candidateUrl = typeof next.url === 'string' ? next.url.trim() : this.webhookConfig.url;
    const candidateEnabled = Boolean(next.enabled ?? this.webhookConfig.enabled);

    if (candidateEnabled && candidateUrl) {
      const check = validateWebhookUrl(candidateUrl);
      if (!check.valid) {
        return { ok: false, config: this.getWebhookConfig(), error: check.reason };
      }
    }

    this.webhookConfig = {
      enabled: candidateEnabled && Boolean(candidateUrl),
      url: candidateUrl,
      timeout_ms: Math.min(10000, Math.max(1000, Number(next.timeout_ms ?? 4000) || 4000)),
      max_retries: Math.min(3, Math.max(0, Number(next.max_retries ?? 1) || 1)),
    };
    return { ok: true, config: this.getWebhookConfig() };
  }

  public getRecentAlerts(limit = 100): SiemAlertV1[] {
    return this.recentAlerts.slice(0, Math.min(200, Math.max(1, limit)));
  }

  public getDeliveryLog(limit = 40): WebhookDeliveryRecord[] {
    return this.deliveryLog.slice(0, limit);
  }

  public clearAlerts(): void {
    this.recentAlerts = [];
    this.deliveryLog = [];
    this.offlineQueue = [];
    this.sessionBuffers.clear();
    this.correlator.reset();
    this.eventsProcessedCount = 0;
    try {
      this.ensureLogDir();
      fs.writeFileSync(SIEM_ALERTS_LOG_PATH, '', 'utf-8');
    } catch {
      // ignore
    }
    this.broadcastEvent('reset', { cleared: true });
  }

  public registerSseClient(res: Response): () => void {
    this.sseClients.add(res);
    res.write(`event: connected\ndata: ${JSON.stringify({ subscribers: this.sseClients.size, ts: new Date().toISOString() })}\n\n`);

    const keepAlive = setInterval(() => {
      try {
        res.write(': heartbeat\n\n');
      } catch {
        clearInterval(keepAlive);
        this.sseClients.delete(res);
      }
    }, 15000);

    return () => {
      clearInterval(keepAlive);
      this.sseClients.delete(res);
    };
  }

  public broadcastEvent(eventName: string, data: unknown): void {
    const payload = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of Array.from(this.sseClients)) {
      try {
        client.write(payload);
      } catch {
        this.sseClients.delete(client);
      }
    }
  }

  private appendNdjson(alert: SiemAlertV1): 'appended' | 'error' {
    try {
      this.ensureLogDir();
      fs.appendFileSync(SIEM_ALERTS_LOG_PATH, `${JSON.stringify(alert)}\n`, 'utf-8');
      return 'appended';
    } catch {
      return 'error';
    }
  }

  private async deliverWebhook(
    alert: SiemAlertV1
  ): Promise<{ status: 'disabled' | 'success' | 'retry' | 'offline_queue'; detail?: string }> {
    if (!this.webhookConfig.enabled || !this.webhookConfig.url) {
      return { status: 'disabled' };
    }

    const check = validateWebhookUrl(this.webhookConfig.url);
    if (!check.valid) {
      this.deliveryLog.unshift({
        alert_id: alert.alert_id,
        timestamp: new Date().toISOString(),
        url: this.webhookConfig.url,
        status: 'offline_queue',
        error: check.reason,
      });
      this.deliveryLog = this.deliveryLog.slice(0, 100);
      return { status: 'offline_queue', detail: check.reason };
    }

    let lastErr = '';
    for (let attempt = 0; attempt <= this.webhookConfig.max_retries; attempt++) {
      try {
        const resp = await fetch(check.parsed!.toString(), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(alert),
          signal: AbortSignal.timeout(this.webhookConfig.timeout_ms),
        });
        if (resp.ok) {
          this.deliveryLog.unshift({
            alert_id: alert.alert_id,
            timestamp: new Date().toISOString(),
            url: this.webhookConfig.url,
            status: 'success',
            http_status: resp.status,
          });
          this.deliveryLog = this.deliveryLog.slice(0, 100);
          return { status: 'success', detail: `HTTP ${resp.status}` };
        }
        lastErr = `HTTP ${resp.status}`;
      } catch (err) {
        lastErr = err instanceof Error ? err.message : String(err);
      }
    }

    const status = this.webhookConfig.max_retries > 0 ? 'retry' : 'offline_queue';
    this.offlineQueue.push(alert);
    if (this.offlineQueue.length > 500) this.offlineQueue.shift();

    this.deliveryLog.unshift({
      alert_id: alert.alert_id,
      timestamp: new Date().toISOString(),
      url: this.webhookConfig.url,
      status: status === 'retry' ? 'retry' : 'offline_queue',
      error: lastErr.slice(0, 120),
    });
    this.deliveryLog = this.deliveryLog.slice(0, 100);
    return { status: 'offline_queue', detail: lastErr.slice(0, 120) };
  }

  /**
   * Ingests raw auditd lines, correlates them, updates per-session sliding window buffers,
   * scores strictly with the frozen bundle (zero refit), triages flagged anomalies, and
   * emits standardized lolbin_privesc_alert_v1 alerts to NDJSON + SSE + optional webhook.
   */
  public async ingestRawLines(
    rawLines: string[],
    loaded: LoadedFrozenBundle,
    opts: LiveIngestOptions = {}
  ): Promise<LiveIngestResult> {
    const detector: DetectorType = opts.detector === 'eif' ? 'eif' : 'iforest';
    const op: OperatingPointKey = opts.operatingPoint || 'fpr_1pct';
    const triageMode: TriageMode = opts.triageMode || 'offline';
    const host = opts.host || 'srv-linux-live';
    const provenance: DataProvenance = opts.provenance || loaded.bundle.provenance;

    const events = this.correlator.pushLines(rawLines, host, provenance, Boolean(opts.flush));
    const activeModel = detector === 'eif' ? loaded.eif : loaded.iforest;
    const thresholdUsed = getThresholdForOperatingPoint(activeModel.thresholds, op);

    const alertsEmitted: SiemAlertV1[] = [];
    let lastScore: number | undefined;

    for (const rawEv of events) {
      // Strictly strip any ground-truth fields before feature extraction, scoring, or triage
      const ev = stripGroundTruth(rawEv);
      const sessKey = `${ev.host}:${ev.session_id || `ppid_${ev.ppid}`}`;
      const buffer = this.sessionBuffers.get(sessKey) || [];

      const { xVec, metadata } = loaded.extractor.transformStreamingEvent(ev, buffer);

      // Update per-session ring buffer AFTER extracting prior-command context
      const maxWin = loaded.extractor.windowSize;
      const nextBuf = [...buffer, ev];
      if (nextBuf.length > maxWin) nextBuf.shift();
      this.sessionBuffers.set(sessKey, nextBuf);
      if (this.sessionBuffers.size > 512) {
        const oldest = this.sessionBuffers.keys().next().value;
        if (oldest) this.sessionBuffers.delete(oldest);
      }

      const ifScore = loaded.iforest.score([xVec]).scores[0] ?? 0;
      const eifScore = loaded.eif.score([xVec]).scores[0] ?? 0;
      const activeScore = detector === 'eif' ? eifScore : ifScore;
      lastScore = activeScore;
      this.eventsProcessedCount++;

      const flagged = activeScore >= thresholdUsed || Boolean(opts.emitAllForDemo);
      if (!flagged) continue;

      const sanitizedPayload = buildSanitizedAnomalyPayload(
        xVec,
        metadata,
        detector,
        activeScore,
        thresholdUsed,
        activeModel
      );

      let triageResult;
      try {
        triageResult = await runSocTriage(sanitizedPayload, triageMode);
      } catch (err) {
        // Fallback strictly flagged inside summary when live streaming cannot interrupt ingestion
        const offline = runOfflineMitreTriage(sanitizedPayload);
        triageResult = {
          ...offline,
          engine_used: `Offline fallback (${triageMode} error: ${err instanceof Error ? err.message.slice(0, 80) : 'unavailable'})`,
        };
      }

      const alertId = `alert-${crypto.randomUUID().slice(0, 12)}`;
      const baseAlert: SiemAlertV1 = {
        schema: 'lolbin_privesc_alert_v1',
        alert_id: alertId,
        emitted_at: new Date().toISOString(),
        host: ev.host,
        provenance,
        detector,
        operating_point: op,
        threshold_used: Number(thresholdUsed.toFixed(4)),
        anomaly_score: Number(activeScore.toFixed(4)),
        score_iforest: Number(ifScore.toFixed(4)),
        score_eif: Number(eifScore.toFixed(4)),
        session_id: ev.session_id,
        event: {
          event_id: ev.event_id,
          timestamp: ev.timestamp,
          pid: ev.pid,
          ppid: ev.ppid,
          uid: ev.uid,
          euid: ev.euid,
          binary: ev.binary,
          parent_binary: ev.parent_binary,
          command_line: ev.command_line,
          cwd: ev.cwd,
          syscall: ev.syscall,
          window_commands: metadata.sliding_window_commands,
        },
        top_feature_deviations: sanitizedPayload.top_feature_deviations,
        triage: triageResult,
        delivery: {
          ndjson_log: 'appended',
          sse_subscribers: this.sseClients.size,
          webhook_status: 'disabled',
        },
      };

      const logStatus = this.appendNdjson(baseAlert);
      const webhookOutcome = await this.deliverWebhook(baseAlert);
      baseAlert.delivery = {
        ndjson_log: logStatus,
        sse_subscribers: this.sseClients.size,
        webhook_status: webhookOutcome.status,
        webhook_detail: webhookOutcome.detail,
      };

      this.recentAlerts.unshift(baseAlert);
      if (this.recentAlerts.length > 200) this.recentAlerts.pop();
      alertsEmitted.push(baseAlert);
      this.broadcastEvent('alert', baseAlert);
    }

    this.broadcastEvent('heartbeat_stats', this.getStats());

    return {
      events_correlated: events.length,
      events_scored: events.length,
      alerts_emitted: alertsEmitted.length,
      alerts: alertsEmitted,
      last_score: lastScore !== undefined ? Number(lastScore.toFixed(4)) : undefined,
      detector,
      operating_point: op,
      threshold_used: thresholdUsed,
    };
  }
}
