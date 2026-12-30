import { Download, Play, Square } from 'lucide-react';
import { useEffect, useReducer, useState } from 'react';
import type { LiveSnapshot, ServerStatus, StoredLog, StreamMessage, WazuhFile } from '../api-types';
import type { DeliveryRecord } from '../core/types';
import type { AlertDossier } from '../siem/dossiers';
import type { LiveSettings } from '../siem/pipeline';
import { AlertDetail } from '../ui/AlertDetail';
import { api, messageOf } from '../ui/api';
import { clock, score, sessionName, whole } from '../ui/format';
import { CaughtByWindow, caughtByWindow, WindowChain } from '../ui/Window';
import {
  Card,
  CopyButton,
  DetectorSwitch,
  Notice,
  PageHeader,
  ProvenanceBadge,
  Segmented,
  Stat,
  ThresholdSelect,
  VerdictPill,
} from '../ui/parts';

type LiveState = Omit<LiveSnapshot, 'type'>;
type Item = LiveState['recent'][number];
const MAX_ROWS = 200;

function reduce(state: LiveState | null, message: StreamMessage): LiveState | null {
  if (message.type === 'snapshot') return message;
  if (!state) return state;
  switch (message.type) {
    case 'alert':
      return { ...state, recent: [{ alert: message.alert, window: message.window }, ...state.recent].slice(0, MAX_ROWS) };
    case 'delivery':
      return {
        ...state,
        recent: state.recent.map((r) =>
          r.alert.alert_id === message.delivery.alert_id ? { ...r, delivery: message.delivery } : r
        ),
      };
    case 'stats':
      return { ...state, stats: message.stats };
    case 'settings':
      return { ...state, settings: message.settings };
    case 'replay':
      return { ...state, replay: message.replay };
    case 'webhook':
      return { ...state, webhook: message.webhook };
    case 'cleared':
      return { ...state, recent: [] };
  }
}

function DeliveryStatus({ delivery }: { delivery?: DeliveryRecord }) {
  if (!delivery) return <span className="muted">sending</span>;
  const text = { sent: 'webhook sent', failed: 'webhook failed', disabled: 'file only' }[delivery.webhook];
  return (
    <span className={delivery.webhook === 'failed' || delivery.ndjson === 'failed' ? 'text-critical' : 'muted'} title={delivery.detail}>
      {delivery.ndjson === 'failed' ? 'file write failed' : text}
    </span>
  );
}

/** The selected alert. The list already has the alert, and the rest of its evidence is fetched. */
function SelectedAlert({ item }: { item: Item }) {
  const { alert, window } = item;
  const [evidence, setEvidence] = useState<AlertDossier | null>(null);
  useEffect(() => {
    let current = true;
    api.alert(alert.alert_id).then((d) => current && setEvidence(d), () => undefined);
    return () => {
      current = false;
    };
  }, [alert.alert_id]);
  return (
    <AlertDetail
      dossier={evidence ?? { alert, window, session: window.steps, z_scores: alert.triage.top_z_features }}
      link={<a href={`#alert/${alert.alert_id}`}>Open as a page</a>}
    />
  );
}

function ReplayControl({ state, logs, onError }: { state: LiveState; logs: StoredLog[]; onError: (m: string) => void }) {
  const [log, setLog] = useState('');
  const [speed, setSpeed] = useState('5');
  const chosen = log || (logs.find((l) => /pilot|attacks/.test(l.id)) ?? logs[0])?.id || '';
  const { replay } = state;
  const run = (action: Promise<unknown>) => {
    onError('');
    action.catch((e) => onError(messageOf(e)));
  };
  return (
    <div className="row">
      <label className="field-inline">
        Recording
        <select value={chosen} onChange={(e) => setLog(e.target.value)} disabled={replay.running}>
          {logs.map((l) => (
            <option key={l.id} value={l.id}>
              {l.description}
            </option>
          ))}
        </select>
      </label>
      <label className="field-inline">
        Speed
        <select value={speed} onChange={(e) => setSpeed(e.target.value)} disabled={replay.running}>
          {['1', '5', '20', '100'].map((s) => (
            <option key={s} value={s}>
              {s}×
            </option>
          ))}
        </select>
      </label>
      {replay.running ? (
        <button type="button" className="button" onClick={() => run(api.stopReplay())}>
          <Square size={14} aria-hidden /> Stop
        </button>
      ) : (
        <button type="button" className="button button-primary" disabled={!chosen} onClick={() => run(api.startReplay(chosen, Number(speed)))}>
          <Play size={14} aria-hidden /> Replay recording
        </button>
      )}
    </div>
  );
}

function Forwarding({ state }: { state: LiveState }) {
  const [files, setFiles] = useState<WazuhFile[]>([]);
  const [open, setOpen] = useState('ossec.conf');
  const [url, setUrl] = useState(state.webhook.url);
  const [result, setResult] = useState<{ tone: 'info' | 'error'; text: string } | null>(null);
  useEffect(() => {
    api.wazuh().then(setFiles, () => undefined);
  }, []);
  const shown = files.find((f) => f.name === open) ?? files[0];
  const save = () =>
    api.webhook(url).then(
      (w) => setResult({ tone: 'info', text: w.url ? 'New alerts will be sent there.' : 'Webhook turned off.' }),
      (e) => setResult({ tone: 'error', text: messageOf(e) })
    );
  return (
    <div className="grid-2">
      <Card title="Where alerts go">
        <p>
          Every alert is added as one JSON line to <code>data/siem_alerts.json</code>, which Wazuh can read directly.
        </p>
        <a className="button" href="/api/siem/alerts/download">
          <Download size={14} aria-hidden /> Download alerts
        </a>
        <h3>Webhook (optional)</h3>
        <form
          className="row"
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <input
            type="url"
            aria-label="Webhook URL"
            placeholder="https://siem.example/hook"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
          <button type="submit" className="button">
            Save
          </button>
        </form>
        {result && <Notice tone={result.tone}>{result.text}</Notice>}
        {!state.webhook.allow_private && (
          <p className="muted small">
            Private addresses are blocked. For a lab SIEM, start the server with{' '}
            <code>SIEM_WEBHOOK_ALLOW_PRIVATE=true</code>.
          </p>
        )}
      </Card>
      <Card title="Wazuh setup" aside={shown && <CopyButton text={shown.content} />}>
        {shown && (
          <>
            <Segmented label="Wazuh file" value={shown.name} onChange={setOpen} options={files.map((f) => ({ value: f.name, label: f.name }))} />
            <pre className="code">{shown.content}</pre>
          </>
        )}
      </Card>
    </div>
  );
}

export function LiveView({ status }: { status: ServerStatus }) {
  const [state, dispatch] = useReducer(reduce, null);
  const [connected, setConnected] = useState(false);
  const [logs, setLogs] = useState<StoredLog[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    const source = new EventSource('/api/siem/stream');
    source.onopen = () => setConnected(true);
    source.onerror = () => setConnected(false);
    source.onmessage = (e) => dispatch(JSON.parse(e.data) as StreamMessage);
    api.logs().then(setLogs, (e) => setError(messageOf(e)));
    return () => source.close();
  }, []);

  if (!state) return <PageHeader title="Live feed" lead={connected ? 'Loading alerts.' : 'Connecting to the live feed.'} />;

  const item = state.recent.find((r) => r.alert.alert_id === selected) ?? state.recent[0];
  const change = (next: Partial<LiveSettings>) =>
    void api.settings({ ...state.settings, ...next }).catch((e) => setError(messageOf(e)));
  const { replay, stats } = state;

  return (
    <>
      <PageHeader title="Live feed" lead="Commands are scored as they arrive. Anything unusual becomes a SIEM alert.">
        <span className={`connection ${connected ? 'on' : ''}`}>{connected ? 'Connected' : 'Reconnecting'}</span>
      </PageHeader>
      {error && <Notice tone="error">{error}</Notice>}
      {replay.error && <Notice tone="error">Replay stopped: {replay.error}</Notice>}

      <Card>
        <ReplayControl state={state} logs={logs} onError={setError} />
        {replay.running && (
          <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={replay.total} aria-valuenow={replay.sent}>
            <span style={{ width: `${replay.total ? (replay.sent / replay.total) * 100 : 0}%` }} />
          </div>
        )}
        <div className="row settings">
          <DetectorSwitch value={state.settings.detector} onChange={(detector) => change({ detector })} />
          <ThresholdSelect value={state.settings.operating_point} onChange={(operating_point) => change({ operating_point })} />
          <Segmented
            label="Triage"
            value={state.settings.triage}
            onChange={(triage) => change({ triage })}
            options={[
              { value: 'offline', label: 'Offline rules' },
              { value: 'llm', label: 'Gemini', disabled: !status.llm.configured },
            ]}
          />
          {!status.llm.configured && <span className="muted small">Set GEMINI_API_KEY to use Gemini.</span>}
        </div>
      </Card>

      <div className="stats">
        <Stat label="Commands scored" value={whole(stats.events)} note="since the server started" />
        <Stat label="Alerts" value={whole(stats.alerts)} note={`${whole(stats.caught_by_window)} only because of the 3-command window`} />
        <Stat label="Audit lines" value={whole(stats.lines)} />
        <Stat label="Hosts" value={whole(stats.hosts)} />
      </div>

      {state.recent.length === 0 ? (
        <Card>
          <div className="empty">
            <h2>No alerts yet</h2>
            <p>Replay a recording above, or send raw auditd lines from a Linux host to:</p>
            <code>POST {status.sensors_url ?? location.origin}/api/ingest/live?provenance={status.bundle?.provenance}</code>
          </div>
        </Card>
      ) : (
        <div className="split">
          <Card
            title="Alerts"
            aside={
              <button type="button" className="button button-quiet" onClick={() => void api.clear()}>
                Clear list
              </button>
            }
          >
            <ul className="alert-list">
              {state.recent.map(({ alert, window, delivery }) => (
                <li key={alert.alert_id}>
                  <button type="button" aria-pressed={alert === item?.alert} onClick={() => setSelected(alert.alert_id)}>
                    <span className="row">
                      <strong className="score">{score(alert.detection.anomaly_score)}</strong>
                      <VerdictPill verdict={alert.triage.verdict} />
                      <ProvenanceBadge value={alert.provenance} />
                      {caughtByWindow(
                        window.alone[alert.detection.detector],
                        alert.detection.anomaly_score,
                        alert.detection.threshold
                      ) && <CaughtByWindow />}
                    </span>
                    <WindowChain binaries={window.steps.map((s) => s.binary)} />
                    <code>{alert.event.command_line}</code>
                    <span className="row muted small">
                      {clock(alert.event.timestamp)}, {alert.host}, session {sessionName(alert.session_id)}
                      <DeliveryStatus delivery={delivery} />
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </Card>
          {item && <SelectedAlert key={item.alert.alert_id} item={item} />}
        </div>
      )}
      <Forwarding state={state} />
    </>
  );
}
