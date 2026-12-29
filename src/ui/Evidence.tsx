import { ShieldAlert } from 'lucide-react';
import type { AuditEvent, FeatureDeviation, SessionStep, TriageOutcome } from '../core/types';
import { DeviationBars } from './charts';
import { clock, sessionName } from './format';
import { DataTable, Details, VerdictPill } from './parts';

const CUE_TEXT: Record<string, string> = {
  spawn_call: 'calls a function that starts a process',
  editor_escape: 'runs a shell command from an editor',
  exec_option: 'uses an option that runs another program',
  command_substitution: 'runs a command inside its arguments',
  inline_code: 'passes code on the command line',
  shell_as_argument: 'hands a shell to another program',
};

type EventFacts = Pick<
  AuditEvent,
  'event_id' | 'pid' | 'ppid' | 'uid' | 'euid' | 'binary' | 'parent_binary' | 'command_line' | 'cwd' | 'file_paths'
>;

export function EventFactsList({ event, session }: { event: EventFacts; session: string }) {
  const escalated = event.uid !== 0 && event.euid === 0;
  return (
    <>
      <pre className="command">{event.command_line}</pre>
      <dl className="facts">
        <div>
          <dt>User</dt>
          <dd>
            uid {event.uid} → euid {event.euid}
            {escalated && <span className="tag tag-strong">gained root</span>}
          </dd>
        </div>
        <div>
          <dt>Process</dt>
          <dd>
            {event.parent_binary} ({event.ppid}) → {event.binary} ({event.pid})
          </dd>
        </div>
        <div>
          <dt>Session</dt>
          <dd>{sessionName(session)}</dd>
        </div>
        <div>
          <dt>Folder</dt>
          <dd>{event.cwd || 'not recorded'}</dd>
        </div>
        <div>
          <dt>Audit id</dt>
          <dd>{event.event_id}</dd>
        </div>
      </dl>
    </>
  );
}

/** Everything the session ran, with the commands the model used marked in blue. */
export function SessionChain({ steps, window }: { steps: SessionStep[]; window: SessionStep[] }) {
  const used = new Set(window.map((s) => s.event_id));
  return (
    <ol className="chain">
      {steps.map((s, i) => {
        const current = i === steps.length - 1;
        return (
          <li key={`${s.event_id}-${i}`} className={current ? 'current' : used.has(s.event_id) ? 'in-window' : ''}>
            <time>{clock(s.timestamp)}</time>
            <div>
              <code>{s.command_line}</code>
              <span className="muted">
                {s.parent_binary} → {s.binary}, pid {s.pid}, euid {s.euid}
              </span>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

const BARS = 8;

export function Why({ features, cues }: { features: FeatureDeviation[]; cues: string[] }) {
  return (
    <>
      {cues.length > 0 && (
        <p>This command {cues.map((c) => CUE_TEXT[c] ?? c).join(' and ')}.</p>
      )}
      <DeviationBars features={features.slice(0, BARS)} />
      <p className="muted small">Distance from normal activity, in standard deviations.</p>
      {features.length > BARS && (
        <Details summary={`All ${features.length} Z-scores`}>
          <DataTable
            head={['Feature', 'Value', 'Benign mean', 'Z-score']}
            rows={features.map((f) => [
              <code key="f">{f.feature}</code>,
              f.value,
              f.benign_mean,
              f.constant_in_training ? 'never varied' : f.z_score.toFixed(2),
            ])}
          />
        </Details>
      )}
    </>
  );
}

export function TriageCard({ outcome }: { outcome: TriageOutcome }) {
  const { result, trace } = outcome;
  return (
    <div className="triage">
      <div className="row">
        <VerdictPill verdict={result.verdict} />
        <span className="tag">{result.mitre_id === 'None' ? 'No ATT&CK match' : result.mitre_id}</span>
        <span className="muted small">
          {Math.round(result.confidence * 100)}% confidence, {result.mode === 'llm' ? trace.engine : 'offline rules'},{' '}
          {result.latency_ms < 1 ? 'under 1' : Math.round(result.latency_ms)} ms
        </span>
      </div>
      <p>{result.summary}</p>
      {result.prompt_injection_flagged && (
        <p className="injection">
          <ShieldAlert size={16} aria-hidden /> This command contains text aimed at an AI analyst. It was treated as
          evidence and not followed.
        </p>
      )}
      {trace.guard_action && <p className="muted small">{trace.guard_action}</p>}
      {trace.fallback_reason && (
        <p className="muted small">Used the offline rules because {trace.fallback_reason}.</p>
      )}
    </div>
  );
}
