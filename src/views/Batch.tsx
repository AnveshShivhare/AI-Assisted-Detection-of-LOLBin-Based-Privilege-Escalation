import { Upload } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { EventDetail, EventPage, RunSummary, ServerStatus, StoredLog, TriageResponse } from '../api-types';
import type { DetectorId, OperatingPoint, TriageMode } from '../core/types';
import { OPERATING_POINT_LABEL } from '../core/types';
import { api, messageOf } from '../ui/api';
import { Histogram } from '../ui/charts';
import { EventFactsList, SessionChain, TriageCard, Why } from '../ui/Evidence';
import { clock, day, percent, score, size, whole } from '../ui/format';
import { CaughtByWindow, caughtByWindow, WindowChain, WindowPanel } from '../ui/Window';
import {
  Card,
  Details,
  DetectorSwitch,
  Notice,
  PageHeader,
  ProvenanceBadge,
  Segmented,
  Stat,
  ThresholdSelect,
} from '../ui/parts';

const PAGE = 25;

function EventPanel({
  run,
  index,
  detector,
  operatingPoint,
  llm,
}: {
  run: RunSummary;
  index: number;
  detector: DetectorId;
  operatingPoint: OperatingPoint;
  llm: boolean;
}) {
  const [detail, setDetail] = useState<EventDetail | null>(null);
  const [triage, setTriage] = useState<TriageResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    let current = true;
    api.event(run.run_id, index).then(
      (d) => current && setDetail(d),
      (e) => current && setError(messageOf(e))
    );
    return () => {
      current = false;
    };
  }, [run.run_id, index]);
  useEffect(() => {
    let current = true;
    api.triage(run.run_id, index, { detector, operating_point: operatingPoint, mode: 'offline' }).then(
      (t) => current && setTriage(t),
      (e) => current && setError(messageOf(e))
    );
    return () => {
      current = false;
    };
  }, [run.run_id, index, detector, operatingPoint]);

  const explain = (mode: TriageMode) => {
    setBusy(true);
    api
      .triage(run.run_id, index, { detector, operating_point: operatingPoint, mode })
      .then(setTriage, (e) => setError(messageOf(e)))
      .finally(() => setBusy(false));
  };

  if (error) return <Notice tone="error">{error}</Notice>;
  if (!detail) return <Card title="Command">Loading.</Card>;
  const { row } = detail;
  const threshold = run.thresholds[detector][operatingPoint].threshold;
  return (
    <Card title="Command">
      <EventFactsList event={detail.event} session={row.session_id} />
      <WindowPanel
        view={detail.window}
        alone={row.scores_alone[detector]}
        withWindow={row.scores[detector]}
        threshold={threshold}
      />
      {row.seen_in_training && (
        <Notice>The model was trained on this command, so its score says nothing about detection.</Notice>
      )}
      {triage && <TriageCard outcome={triage} />}
      <button type="button" className="button" disabled={!llm || busy} onClick={() => explain('llm')}>
        {busy ? 'Asking Gemini' : 'Ask Gemini to explain'}
      </button>
      {!llm && <span className="muted small"> Needs GEMINI_API_KEY on the server.</span>}
      <h3>Session so far</h3>
      <p className="muted small">The 3-command window is marked in blue, ending at the red command.</p>
      <SessionChain steps={detail.session} window={detail.window.steps} />
      <h3>Why it stands out</h3>
      <Why features={detail.z_scores} cues={detail.exec_cues} />
      {triage && (
        <Details summary="Exactly what the explainer received">
          <pre className="code">{JSON.stringify(triage.payload, null, 2)}</pre>
        </Details>
      )}
    </Card>
  );
}

function LogPicker({
  onRun,
  onError,
}: {
  onRun: (run: RunSummary) => void;
  onError: (message: string) => void;
}) {
  const [logs, setLogs] = useState<StoredLog[]>([]);
  const [busy, setBusy] = useState('');
  const [over, setOver] = useState(false);
  useEffect(() => {
    api.logs().then(setLogs, (e) => onError(messageOf(e)));
  }, [onError]);
  const run = (name: string, work: Promise<RunSummary>) => {
    setBusy(name);
    onError('');
    work.then(onRun, (e) => onError(messageOf(e))).finally(() => setBusy(''));
  };
  const upload = (file: File | undefined) => file && run(file.name, api.scoreUpload(file));
  return (
    <div className="grid-2">
      <Card title="Stored logs">
        <ul className="log-list">
          {logs.map((l) => (
            <li key={l.id}>
              <button type="button" disabled={busy !== ''} onClick={() => run(l.name, api.scoreStored(l.id))}>
                <span>
                  <strong>{l.description}</strong>
                  <span className="muted small">
                    {l.name}, {size(l.size_bytes)}
                  </span>
                </span>
                <ProvenanceBadge value={l.provenance} />
              </button>
            </li>
          ))}
        </ul>
      </Card>
      <Card title="Your own log">
        <label
          className={`drop ${over ? 'over' : ''}`}
          onDragOver={(e) => {
            e.preventDefault();
            setOver(true);
          }}
          onDragLeave={() => setOver(false)}
          onDrop={(e) => {
            e.preventDefault();
            setOver(false);
            upload(e.dataTransfer.files[0]);
          }}
        >
          <Upload size={22} aria-hidden />
          <span>{busy ? `Scoring ${busy}` : 'Drop a .log file here, or click to choose one'}</span>
          <span className="muted small">
            Export it with <code>ausearch --raw</code>. Up to 64 MB.
          </span>
          <input type="file" accept=".log,.txt" disabled={busy !== ''} onChange={(e) => upload(e.target.files?.[0])} />
        </label>
      </Card>
    </div>
  );
}

export function BatchView({ status }: { status: ServerStatus }) {
  const [run, setRun] = useState<RunSummary | null>(null);
  const [error, setError] = useState('');
  const [detector, setDetector] = useState<DetectorId>('iforest');
  const [operatingPoint, setOperatingPoint] = useState<OperatingPoint>('fpr_1pct');
  const [show, setShow] = useState<'flagged' | 'all'>('flagged');
  const [sort, setSort] = useState<'score' | 'time'>('score');
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<EventPage | null>(null);
  const [selected, setSelected] = useState<number | null>(null);

  useEffect(() => {
    if (!run) return;
    let current = true;
    const timer = setTimeout(() => {
      api
        .events(run.run_id, { detector, operating_point: operatingPoint, flagged: show === 'flagged', sort, search, offset, limit: PAGE })
        .then(
          (p) => current && setPage(p),
          (e) => current && setError(messageOf(e))
        );
    }, 120);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [run, detector, operatingPoint, show, sort, search, offset]);

  /** Any change to the filters starts again from the first page. */
  const filter =
    <T,>(set: (value: T) => void) =>
    (value: T) => {
      set(value);
      setOffset(0);
    };

  if (!run) {
    return (
      <>
        <PageHeader title="Log triage" lead="Score a whole auditd log with the frozen model and read through what stands out." />
        {error && <Notice tone="error">{error}</Notice>}
        <LogPicker
          onError={setError}
          onRun={(r) => {
            setRun(r);
            setPage(null);
            setSelected(null);
            setOffset(0);
          }}
        />
      </>
    );
  }

  const flagged = run.flagged[detector][operatingPoint];
  const { threshold } = run.thresholds[detector][operatingPoint];
  const index = selected ?? page?.rows[0]?.index ?? null;
  return (
    <>
      <PageHeader title={run.name} lead={`${day(run.first_event)} to ${day(run.last_event)}, scored with ${run.bundle.name}`}>
        <ProvenanceBadge value={run.provenance} />
        <button type="button" className="button" onClick={() => setRun(null)}>
          Choose another log
        </button>
      </PageHeader>
      {error && <Notice tone="error">{error}</Notice>}
      {run.seen_in_training > 0 && (
        <Notice>
          The model was trained on the first {whole(run.seen_in_training)} commands of this log. Only the last{' '}
          {whole(run.events - run.seen_in_training)} are a fair test.
        </Notice>
      )}
      <div className="stats">
        <Stat label="Commands" value={whole(run.events)} note={`${whole(run.lines)} audit lines`} />
        <Stat label="Flagged" value={whole(flagged)} note={`${percent(flagged / run.events, 2)}${page ? `, ${whole(page.caught_by_window)} only because of the 3-command window` : ''}`} />
        <Stat label="Failed lookups skipped" value={whole(run.failed_execs)} />
        <Stat label="Unreadable lines" value={whole(run.unparsed_lines)} />
      </div>
      <Card>
        <div className="row settings">
          <DetectorSwitch value={detector} onChange={filter(setDetector)} />
          <ThresholdSelect value={operatingPoint} onChange={filter(setOperatingPoint)} />
          <Segmented
            label="Commands shown"
            value={show}
            onChange={filter(setShow)}
            options={[
              { value: 'flagged', label: 'Flagged' },
              { value: 'all', label: 'All' },
            ]}
          />
          <Segmented
            label="Order"
            value={sort}
            onChange={filter(setSort)}
            options={[
              { value: 'score', label: 'By score' },
              { value: 'time', label: 'By time' },
            ]}
          />
          <input type="search" aria-label="Search commands" placeholder="Search commands" value={search} onChange={(e) => filter(setSearch)(e.target.value)} />
        </div>
        <Histogram bins={run.histogram[detector]} threshold={threshold} detector={detector} />
        <p className="muted small">Commands by anomaly score. Coloured bars are flagged at {OPERATING_POINT_LABEL[operatingPoint]}.</p>
      </Card>
      <div className="split">
        <Card
          title={`${whole(page?.total ?? 0)} commands`}
          aside={
            <div className="row">
              <button type="button" className="button button-quiet" disabled={offset === 0} onClick={() => setOffset(offset - PAGE)}>
                Previous
              </button>
              <button type="button" className="button button-quiet" disabled={!page || offset + PAGE >= page.total} onClick={() => setOffset(offset + PAGE)}>
                Next
              </button>
            </div>
          }
        >
          {page?.total === 0 && <p className="muted">Nothing matches. Try a looser threshold or show all commands.</p>}
          <ul className="alert-list">
            {page?.rows.map((r) => (
              <li key={r.index}>
                <button type="button" aria-pressed={r.index === index} onClick={() => setSelected(r.index)}>
                  <span className="row">
                    <strong className="score">{score(r.scores[detector])}</strong>
                    <span className="muted small">{clock(r.timestamp)}</span>
                    {r.uid !== 0 && r.euid === 0 && <span className="tag tag-strong">gained root</span>}
                    {caughtByWindow(r.scores_alone[detector], r.scores[detector], threshold) && <CaughtByWindow />}
                    {r.seen_in_training && <span className="tag">training data</span>}
                  </span>
                  <WindowChain binaries={r.window_binaries} />
                  <code>{r.command_line}</code>
                </button>
              </li>
            ))}
          </ul>
        </Card>
        {index !== null && page && page.total > 0 && (
          <EventPanel key={index} run={run} index={index} detector={detector} operatingPoint={operatingPoint} llm={status.llm.configured} />
        )}
      </div>
    </>
  );
}
