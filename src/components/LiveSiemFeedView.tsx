import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Check,
  Copy,
  Download,
  Play,
  ShieldAlert,
  Square,
  Trash2,
  Webhook,
} from 'lucide-react';
import type {
  DetectorType,
  OperatingPointKey,
  SiemAlertV1,
  TriageMode,
  TriageResult,
  WebhookConfig,
  WebhookDeliveryRecord,
} from '../core/types';
import type { ReplayStatus } from '../siem/replay';

const WAZUH_CONFIG_SNIPPET = `<localfile>
  <log_format>json</log_format>
  <location>/var/log/ai-edr/siem_alerts.json</location>
</localfile>`;

interface Props {
  geminiConfigured: boolean;
}

export const LiveSiemFeedView: React.FC<Props> = ({ geminiConfigured }) => {
  const [alerts, setAlerts] = useState<SiemAlertV1[]>([]);
  const [deliveryLog, setDeliveryLog] = useState<WebhookDeliveryRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [sseConnected, setSseConnected] = useState(false);
  const [replay, setReplay] = useState<ReplayStatus>({
    running: false,
    source_name: '',
    provenance: 'SYNTHETIC',
    sent: 0,
    total: 0,
    alerts_emitted: 0,
    events_per_sec: 2,
  });
  const [stats, setStats] = useState({
    events_processed: 0,
    alerts_emitted: 0,
    sse_subscribers: 0,
    offline_queue_count: 0,
    active_sessions: 0,
  });

  // Live replay & webhook settings
  const [detector, setDetector] = useState<DetectorType>('eif');
  const [operatingPoint, setOperatingPoint] = useState<OperatingPointKey>('fpr_1pct');
  const [triageMode, setTriageMode] = useState<TriageMode>('offline');
  const [webhookUrl, setWebhookUrl] = useState('');
  const [webhookEnabled, setWebhookEnabled] = useState(false);
  const [webhookMsg, setWebhookMsg] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [copiedWazuh, setCopiedWazuh] = useState(false);

  // Re-triage state for selected alert
  const [reTriage, setReTriage] = useState<{ mode: TriageMode; result?: TriageResult; error?: string; loading: boolean }>({
    mode: 'offline',
    loading: false,
  });

  const loadSnapshot = async () => {
    try {
      const resp = await fetch('/api/siem/alerts');
      if (!resp.ok) return;
      const json = await resp.json();
      setAlerts(json.alerts || []);
      setDeliveryLog(json.delivery_log || []);
      if (json.stats) setStats(json.stats);
      if (json.replay) setReplay(json.replay);
      if (json.webhook) {
        const wc = json.webhook as WebhookConfig;
        setWebhookUrl(wc.url || '');
        setWebhookEnabled(Boolean(wc.enabled));
      }
      if (!selectedId && json.alerts?.length > 0) {
        setSelectedId(json.alerts[0].alert_id);
      }
    } catch {
      // ignore transient network errors
    }
  };

  useEffect(() => {
    void loadSnapshot();
    const es = new EventSource('/api/siem/stream');
    es.addEventListener('connected', () => setSseConnected(true));
    es.addEventListener('alert', (e) => {
      try {
        const alert = JSON.parse((e as MessageEvent).data) as SiemAlertV1;
        setAlerts((prev) => [alert, ...prev].slice(0, 200));
        setSelectedId((cur) => cur || alert.alert_id);
      } catch {
        // ignore
      }
    });
    es.addEventListener('replay_status', (e) => {
      try {
        setReplay(JSON.parse((e as MessageEvent).data));
      } catch {
        // ignore
      }
    });
    es.addEventListener('heartbeat_stats', (e) => {
      try {
        setStats(JSON.parse((e as MessageEvent).data));
      } catch {
        // ignore
      }
    });
    es.addEventListener('reset', () => {
      setAlerts([]);
      setDeliveryLog([]);
      setSelectedId(null);
    });
    es.onerror = () => setSseConnected(false);
    return () => es.close();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const selectedAlert = alerts.find((a) => a.alert_id === selectedId) || alerts[0] || null;

  const handleStartReplay = async () => {
    const resp = await fetch('/api/replay/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        eventsPerSec: 2,
        detector,
        operatingPoint,
        triageMode,
      }),
    });
    if (resp.ok) {
      setReplay(await resp.json());
    }
  };

  const handleStopReplay = async () => {
    const resp = await fetch('/api/replay/stop', { method: 'POST' });
    if (resp.ok) {
      setReplay(await resp.json());
    }
  };

  const handleClear = async () => {
    await fetch('/api/siem/alerts', { method: 'DELETE' });
    setAlerts([]);
    setSelectedId(null);
    setDeliveryLog([]);
    setReTriage({ mode: 'offline', loading: false });
  };

  const handleSaveWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    setWebhookMsg(null);
    const resp = await fetch('/api/siem/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: webhookEnabled, url: webhookUrl }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      setWebhookMsg({ kind: 'err', text: data.error || 'Webhook configuration rejected.' });
      return;
    }
    setWebhookMsg({
      kind: 'ok',
      text: data.config?.enabled ? 'Webhook active (SSRF check passed).' : 'Webhook disabled; logging to NDJSON & SSE.',
    });
  };

  const handleReTriage = async (alert: SiemAlertV1, mode: TriageMode) => {
    setReTriage({ mode, loading: true });
    try {
      const resp = await fetch('/api/triage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode,
          payload: {
            event_id: alert.event.event_id,
            timestamp: alert.event.timestamp,
            host: alert.host,
            pid: alert.event.pid,
            ppid: alert.event.ppid,
            uid: alert.event.uid,
            euid: alert.event.euid,
            session_id: alert.session_id,
            binary: alert.event.binary,
            parent_binary: alert.event.parent_binary,
            command_line: alert.event.command_line,
            cwd: alert.event.cwd,
            syscall: alert.event.syscall,
            detector: alert.detector,
            anomaly_score: alert.anomaly_score,
            threshold_used: alert.threshold_used,
            top_feature_deviations: alert.top_feature_deviations,
            sliding_window_commands: alert.event.window_commands,
          },
        }),
      });
      const json = await resp.json();
      if (!resp.ok) {
        setReTriage({ mode, loading: false, error: json.error || `HTTP ${resp.status}` });
        return;
      }
      setReTriage({ mode, loading: false, result: json as TriageResult });
    } catch (err) {
      setReTriage({
        mode,
        loading: false,
        error: err instanceof Error ? err.message : 'Triage request failed',
      });
    }
  };

  const activeTriage =
    reTriage.result && selectedAlert && reTriage.mode !== 'offline'
      ? reTriage.result
      : selectedAlert?.triage;

  const copyWazuh = async () => {
    try {
      await navigator.clipboard.writeText(WAZUH_CONFIG_SNIPPET);
      setCopiedWazuh(true);
      setTimeout(() => setCopiedWazuh(false), 1800);
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-5">
      {/* Control Strip */}
      <div className="panel-surface p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          {!replay.running ? (
            <button
              onClick={handleStartReplay}
              className="inline-flex items-center gap-2 bg-slate-900 hover:bg-slate-800 text-white text-sm font-medium px-4 py-2 transition-colors cursor-pointer"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              Start Live Replay Demo
            </button>
          ) : (
            <button
              onClick={handleStopReplay}
              className="inline-flex items-center gap-2 bg-rose-700 hover:bg-rose-800 text-white text-sm font-medium px-4 py-2 transition-colors cursor-pointer"
            >
              <Square className="w-3.5 h-3.5 fill-current" />
              Stop Replay ({replay.sent}/{replay.total})
            </button>
          )}

          <select
            aria-label="Live detector algorithm"
            value={detector}
            onChange={(e) => setDetector(e.target.value as DetectorType)}
            className="text-xs font-medium bg-white border border-slate-300 px-2.5 py-2 text-slate-800"
          >
            <option value="eif">Extended Isolation Forest (EIF)</option>
            <option value="iforest">Isolation Forest (iForest)</option>
          </select>

          <select
            aria-label="Calibrated FPR operating point"
            value={operatingPoint}
            onChange={(e) => setOperatingPoint(e.target.value as OperatingPointKey)}
            className="text-xs font-medium bg-white border border-slate-300 px-2.5 py-2 text-slate-800"
          >
            <option value="fpr_1pct">Calibrated 1.0% FPR</option>
            <option value="fpr_05pct">Calibrated 0.5% FPR</option>
            <option value="fpr_01pct">Calibrated 0.1% FPR</option>
            <option value="default_050">Default 0.50</option>
          </select>

          <select
            aria-label="Default triage engine"
            value={triageMode}
            onChange={(e) => setTriageMode(e.target.value as TriageMode)}
            className="text-xs font-medium bg-white border border-slate-300 px-2.5 py-2 text-slate-800"
          >
            <option value="offline">Triage: Offline MITRE Rules</option>
            <option value="gemini-3.5-flash-lite">
              Triage: Gemini 3.5 Flash-Lite{geminiConfigured ? '' : ' (No Key)'}
            </option>
            <option value="gemini-helium">
              Triage: Gemini Helium{geminiConfigured ? '' : ' (No Key)'}
            </option>
          </select>
        </div>

        <div className="flex items-center gap-2">
          <a
            href="/api/siem/alerts/download"
            className="inline-flex items-center gap-1.5 text-xs font-medium border border-slate-300 bg-white hover:bg-slate-50 text-slate-700 px-3 py-2"
          >
            <Download className="w-3.5 h-3.5" />
            NDJSON Log
          </a>
          <button
            onClick={handleClear}
            className="inline-flex items-center gap-1.5 text-xs font-medium border border-slate-300 bg-white hover:bg-slate-50 text-slate-700 px-3 py-2 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Clear
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="panel-surface p-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            SSE Stream
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className={`w-2 h-2 rounded-full ${sseConnected ? 'bg-emerald-600' : 'bg-amber-500'}`} />
            <span className="text-lg font-bold text-slate-900">
              {sseConnected ? 'Connected' : 'Reconnecting'}
            </span>
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
            {stats.sse_subscribers} live console client{stats.sse_subscribers === 1 ? '' : 's'}
          </div>
        </div>

        <div className="panel-surface p-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Events Scored (Zero-Refit)
          </div>
          <div className="mt-1 text-2xl font-bold text-slate-900 tabular-nums">
            {stats.events_processed}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
            {stats.active_sessions} active auditd session{stats.active_sessions === 1 ? '' : 's'}
          </div>
        </div>

        <div className="panel-surface p-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Emitted SIEM Alerts
          </div>
          <div className="mt-1 text-2xl font-bold text-rose-700 tabular-nums">
            {alerts.length}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 font-mono">
            lolbin_privesc_alert_v1
          </div>
        </div>

        <div className="panel-surface p-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Injection Flags Caught
          </div>
          <div className="mt-1 text-2xl font-bold text-amber-700 tabular-nums">
            {alerts.filter((a) => a.triage.prompt_injection_flagged).length}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            &lt;untrusted_telemetry&gt; isolated
          </div>
        </div>
      </div>

      {/* Main Split Workspace */}
      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)] gap-5 items-start">
        {/* Alert Feed Table */}
        <div className="panel-surface min-w-0">
          <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-bold text-slate-900">Real-Time SIEM Alert Feed</h2>
              <p className="text-xs text-slate-500">
                POST <code className="text-slate-700">/api/ingest/live</code> → frozen bundle → NDJSON + SSE + optional webhook
              </p>
            </div>
            {replay.running && (
              <span className="text-xs font-medium text-emerald-700 flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5" />
                Streaming {replay.source_name}
              </span>
            )}
          </div>

          {alerts.length === 0 ? (
            <div className="px-6 py-14 text-center">
              <ShieldAlert className="w-8 h-8 text-slate-300 mx-auto mb-3" />
              <p className="text-sm font-semibold text-slate-700">No SIEM alerts emitted yet</p>
              <p className="text-xs text-slate-500 mt-1 max-w-md mx-auto">
                Click <strong>Start Live Replay Demo</strong> to stream correlated Linux{' '}
                <code>auditd</code> lines through the frozen detector, or point your Ubuntu VM{' '}
                <code>capture_kit/live_shipper.sh</code> at <code>/api/ingest/live</code>.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto max-h-[540px] overflow-y-auto">
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 bg-slate-50 border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-3.5 py-2.5">Binary / Command</th>
                    <th className="px-2.5 py-2.5">MITRE</th>
                    <th className="px-2.5 py-2.5 text-right">Score</th>
                    <th className="px-2.5 py-2.5">Source</th>
                    <th className="px-3 py-2.5">Delivery</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-xs">
                  {alerts.map((a) => {
                    const isSelected = selectedAlert?.alert_id === a.alert_id;
                    const isRoot = a.event.euid === 0;
                    return (
                      <tr
                        key={a.alert_id}
                        onClick={() => {
                          setSelectedId(a.alert_id);
                          setReTriage({ mode: 'offline', loading: false });
                        }}
                        className={`cursor-pointer transition-colors ${
                          isSelected ? 'bg-slate-100' : 'hover:bg-slate-50'
                        }`}
                      >
                        <td className="px-3.5 py-2.5 min-w-0 max-w-[260px]">
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`font-mono font-semibold ${
                                isRoot ? 'text-rose-700' : 'text-slate-900'
                              }`}
                            >
                              {a.event.binary}
                            </span>
                            <span className="text-[10px] font-mono text-slate-500 tabular-nums">
                              uid={a.event.uid}→euid={a.event.euid}
                            </span>
                            {a.triage.prompt_injection_flagged && (
                              <span
                                title="Prompt injection detected inside command telemetry"
                                className="inline-flex items-center gap-0.5 text-[10px] font-semibold text-amber-800 bg-amber-50 border border-amber-300 px-1"
                              >
                                <AlertTriangle className="w-2.5 h-2.5" />
                                INJECT
                              </span>
                            )}
                          </div>
                          <div className="font-mono text-[11px] text-slate-600 truncate mt-0.5">
                            {a.event.command_line}
                          </div>
                        </td>
                        <td className="px-2.5 py-2.5 font-mono text-[11px] text-slate-800 whitespace-nowrap">
                          {a.triage.mitre_id}
                        </td>
                        <td className="px-2.5 py-2.5 text-right font-mono font-semibold tabular-nums whitespace-nowrap">
                          <span className={a.anomaly_score >= 0.75 ? 'text-rose-700' : 'text-slate-900'}>
                            {a.anomaly_score.toFixed(3)}
                          </span>
                        </td>
                        <td className="px-2.5 py-2.5 whitespace-nowrap">
                          <span
                            className={`text-[10px] font-semibold uppercase tracking-wide ${
                              a.provenance === 'REAL_AUDITD'
                                ? 'text-emerald-700'
                                : 'text-amber-700'
                            }`}
                          >
                            {a.provenance === 'REAL_AUDITD' ? 'REAL' : 'SYNTH'}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 text-[11px] text-slate-600 whitespace-nowrap">
                          {a.delivery.webhook_status === 'success'
                            ? 'Hook OK'
                            : a.delivery.webhook_status === 'offline_queue'
                              ? 'Queued'
                              : 'NDJSON+SSE'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Right Inspector: Session Chain + Hardened Triage Dossier */}
        <div className="space-y-4 min-w-0">
          {selectedAlert ? (
            <div className="panel-surface p-4 space-y-4">
              <div className="flex items-start justify-between gap-3 border-b border-slate-200 pb-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-[11px] font-mono font-semibold text-slate-500">
                      {selectedAlert.alert_id}
                    </span>
                    <span
                      className={`text-[10px] font-semibold uppercase tracking-wider px-1.5 py-0.5 border ${
                        selectedAlert.provenance === 'REAL_AUDITD'
                          ? 'text-emerald-800 bg-emerald-50 border-emerald-200'
                          : 'text-amber-800 bg-amber-50 border-amber-200'
                      }`}
                    >
                      {selectedAlert.provenance}
                    </span>
                  </div>
                  <h3 className="text-base font-bold text-slate-900 mt-1">
                    {activeTriage?.verdict}
                  </h3>
                  <div className="text-xs text-slate-600 mt-0.5 font-mono tabular-nums">
                    MITRE {activeTriage?.mitre_id} · iForest {selectedAlert.score_iforest.toFixed(3)} · EIF {selectedAlert.score_eif.toFixed(3)}
                  </div>
                </div>
                <div className="text-right shrink-0">
                  <div className="text-[10px] font-semibold uppercase text-slate-500">Anomaly</div>
                  <div className="text-2xl font-extrabold text-rose-700 tabular-nums">
                    {selectedAlert.anomaly_score.toFixed(3)}
                  </div>
                </div>
              </div>

              {/* Prompt Injection Guard Notice */}
              {activeTriage?.prompt_injection_flagged && (
                <div className="border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900 flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
                  <div>
                    <strong>Prompt-injection attempt flagged &amp; contained.</strong> Attacker text inside{' '}
                    <code>&lt;untrusted_telemetry&gt;</code> attempted to manipulate triage instructions.
                    Numerical detector score remains unchanged.
                  </div>
                </div>
              )}

              {/* Visual Session Sequence Flow */}
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">
                  Session Sliding Window ({selectedAlert.session_id})
                </div>
                <div className="grid grid-cols-1 gap-2">
                  {selectedAlert.event.window_commands.map((cmd, idx) => (
                    <div
                      key={idx}
                      className="panel-muted px-3 py-2 flex items-start gap-2 min-w-0"
                    >
                      <span className="text-[10px] font-mono font-semibold text-slate-500 shrink-0 mt-0.5">
                        T-{selectedAlert.event.window_commands.length - idx}
                      </span>
                      <code className="text-[11px] text-slate-700 break-all min-w-0">{cmd}</code>
                    </div>
                  ))}
                  <div className="border border-rose-300 bg-rose-50 px-3 py-2 flex items-start gap-2 min-w-0">
                    <ArrowRight className="w-3.5 h-3.5 text-rose-700 shrink-0 mt-0.5" />
                    <div className="min-w-0">
                      <div className="text-[10px] font-mono font-semibold text-rose-800">
                        T-0 FLAGGED · PID {selectedAlert.event.pid} ({selectedAlert.event.parent_binary} → {selectedAlert.event.binary}) · uid={selectedAlert.event.uid}→euid={selectedAlert.event.euid}
                      </div>
                      <code className="text-[11px] text-rose-950 font-semibold break-all block mt-0.5">
                        {selectedAlert.event.command_line}
                      </code>
                    </div>
                  </div>
                </div>
              </div>

              {/* Hardened SOC Triage Summary + Re-Triage Selector */}
              <div className="space-y-2 border-t border-slate-200 pt-3">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                    Hardened SOC Triage Dossier
                  </span>
                  <div className="flex items-center gap-1.5">
                    <button
                      onClick={() => handleReTriage(selectedAlert, 'offline')}
                      className="text-[11px] px-2 py-1 border border-slate-300 bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
                    >
                      Offline Rules
                    </button>
                    <button
                      onClick={() => handleReTriage(selectedAlert, 'gemini-3.5-flash-lite')}
                      className="text-[11px] px-2 py-1 border border-slate-300 bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
                    >
                      Flash-Lite
                    </button>
                    <button
                      onClick={() => handleReTriage(selectedAlert, 'gemini-helium')}
                      className="text-[11px] px-2 py-1 border border-slate-300 bg-white hover:bg-slate-50 text-slate-700 cursor-pointer"
                    >
                      Helium
                    </button>
                  </div>
                </div>

                {reTriage.loading && (
                  <p className="text-xs text-slate-500">Running hardened triage ({reTriage.mode})...</p>
                )}
                {reTriage.error && (
                  <div className="border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
                    {reTriage.error}
                  </div>
                )}
                {activeTriage && (
                  <div className="panel-muted p-3 text-xs text-slate-800 space-y-1.5">
                    <p className="leading-relaxed">{activeTriage.summary}</p>
                    <div className="flex items-center justify-between text-[11px] text-slate-500 font-mono pt-1 border-t border-slate-200">
                      <span>{activeTriage.engine_used}</span>
                      <span className="tabular-nums">
                        conf={activeTriage.confidence.toFixed(2)} · {activeTriage.latency_ms}ms
                      </span>
                    </div>
                  </div>
                )}
              </div>

              {/* Standardized JSON Payload Preview */}
              <details className="border-t border-slate-200 pt-2">
                <summary className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 cursor-pointer hover:text-slate-800">
                  Inspect lolbin_privesc_alert_v1 JSON
                </summary>
                <pre className="mt-2 p-2.5 bg-slate-900 text-slate-100 text-[10px] overflow-x-auto max-h-52">
                  {JSON.stringify(selectedAlert, null, 2)}
                </pre>
              </details>
            </div>
          ) : (
            <div className="panel-surface p-6 text-xs text-slate-500">
              Select an alert from the live stream to inspect its session command chain and hardened SOC triage dossier.
            </div>
          )}

          {/* SIEM Webhook Forwarding Configuration */}
          <div className="panel-surface p-4 space-y-3">
            <div className="flex items-center gap-2">
              <Webhook className="w-4 h-4 text-slate-700" />
              <h3 className="text-sm font-bold text-slate-900">Outbound SIEM Webhook (SSRF-Protected)</h3>
            </div>
            <form onSubmit={handleSaveWebhook} className="space-y-2.5">
              <input
                type="url"
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                placeholder="https://soar.example.org/webhooks/edr-alerts"
                className="w-full text-xs font-mono border border-slate-300 px-2.5 py-2 bg-white text-slate-900"
              />
              <div className="flex items-center justify-between gap-2">
                <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={webhookEnabled}
                    onChange={(e) => setWebhookEnabled(e.target.checked)}
                  />
                  Enable live HTTP POST forwarding
                </label>
                <button
                  type="submit"
                  className="text-xs font-medium bg-slate-900 hover:bg-slate-800 text-white px-3 py-1.5 cursor-pointer"
                >
                  Save Target
                </button>
              </div>
              {webhookMsg && (
                <p
                  className={`text-xs ${
                    webhookMsg.kind === 'ok' ? 'text-emerald-700' : 'text-rose-700'
                  }`}
                >
                  {webhookMsg.text}
                </p>
              )}
              <p className="text-[11px] text-slate-500">
                Blocks loopback, RFC-1918 private, and cloud-metadata IPs. Failed deliveries queue cleanly in memory.
              </p>
            </form>

            {deliveryLog.length > 0 && (
              <div className="border-t border-slate-200 pt-2 space-y-1 max-h-28 overflow-y-auto">
                {deliveryLog.slice(0, 6).map((d, i) => (
                  <div key={i} className="text-[11px] font-mono flex justify-between gap-2 text-slate-600">
                    <span className="truncate">{d.alert_id}</span>
                    <span className={d.status === 'success' ? 'text-emerald-700' : 'text-amber-700'}>
                      {d.status} {d.http_status ? `(${d.http_status})` : ''}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Wazuh localfile Copy Panel */}
          <div className="panel-surface p-4 space-y-2">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">Wazuh &lt;localfile&gt; Ingestion Config</h3>
              <button
                onClick={copyWazuh}
                className="inline-flex items-center gap-1 text-[11px] font-medium border border-slate-300 px-2 py-1 hover:bg-slate-50 text-slate-700 cursor-pointer"
              >
                {copiedWazuh ? <Check className="w-3 h-3 text-emerald-700" /> : <Copy className="w-3 h-3" />}
                {copiedWazuh ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="p-2.5 bg-slate-900 text-slate-100 text-[11px] overflow-x-auto">
              {WAZUH_CONFIG_SNIPPET}
            </pre>
            <p className="text-[11px] text-slate-500">
              Every live alert is appended as NDJSON to <code>data/siem_alerts.json</code> for direct Wazuh/Filebeat tailing.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
