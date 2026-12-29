import { ArrowRight } from 'lucide-react';
import { Fragment } from 'react';
import type { WindowStep, WindowView } from '../core/window';
import { score } from './format';
import { Stat } from './parts';

/** The window measures in plain words. Keys are the model's own feature names. */
const PATTERN_TEXT: Record<string, string> = {
  win_max_exec_cues: 'One command tells another program what to run',
  win_max_lineage_surprisal: 'A program was started by an unusual parent',
  win_mean_binary_surprisal: 'Rarely used programs, one after another',
  win_max_unknown_tokens: 'Contains words never seen in training',
  win_max_entropy: 'Contains unusually random-looking text',
  win_transition_ratio: 'An ordinary user ran commands as root',
  win_escalated: 'Moved from ordinary user to root inside the window',
  win_sensitive_paths: 'Touches protected files, such as /etc/passwd',
  win_distinct_binaries: 'A different program each time',
  binary_changed: 'Switched to a different program',
  entropy_delta: 'Text is far more random than in the command before',
  length_acceleration: 'Much longer than the command before',
};

const POSITION = ['This command', '1 before', '2 before'];

/** True when the command crossed the threshold only with the earlier commands counted in. */
export function caughtByWindow(alone: number, withWindow: number, threshold: number): boolean {
  return withWindow >= threshold && alone < threshold;
}

export function CaughtByWindow() {
  return <span className="tag tag-window">caught by window</span>;
}

/** Program names in the window, oldest first, for one line of a list. */
export function WindowChain({ binaries }: { binaries: string[] }) {
  return (
    <span className="window-chain" title="The 3-command window: the programs scored together">
      {binaries.map((binary, i) => (
        <Fragment key={i}>
          {i > 0 && <ArrowRight size={12} aria-label="then" />}
          <span>{binary}</span>
        </Fragment>
      ))}
    </span>
  );
}

function Step({ step, back }: { step?: WindowStep; back: number }) {
  if (!step) {
    return (
      <li className="missing">
        <span className="muted small">{POSITION[back]}</span>
        <span className="muted small">Nothing earlier in this session</span>
      </li>
    );
  }
  return (
    <li className={back === 0 ? 'current' : ''}>
      <span className="muted small">{POSITION[back]}</span>
      <strong>{step.binary}</strong>
      <code title={step.command_line}>{step.command_line}</code>
      <span className="row">
        {step.euid === 0 && (
          <span className={`tag ${step.uid !== 0 ? 'tag-strong' : ''}`}>{step.uid !== 0 ? 'gained root' : 'root'}</span>
        )}
        {step.exec_cues.length > 0 && <span className="tag">runs another program</span>}
        {step.sensitive_path && <span className="tag">protected file</span>}
        {step.staging_path && <span className="tag">temp folder or URL</span>}
      </span>
    </li>
  );
}

function effect(alone: number, withWindow: number, threshold: number, earlier: number): string {
  if (earlier === 0) return 'Nothing ran before this in its session, so there is no context to add.';
  if (caughtByWindow(alone, withWindow, threshold)) return 'Flagged only because of the commands before it.';
  const change = withWindow - alone;
  const moved = Math.abs(change) < 0.0005 ? 'did not change' : change > 0 ? 'raised' : 'lowered';
  if (withWindow >= threshold) return `Unusual even on its own. The commands before it ${moved} the score.`;
  if (alone >= threshold) return 'Would be flagged on its own, but the commands before it make it look normal.';
  return `Not flagged. The commands before it ${moved} the score.`;
}

export function WindowPanel({
  view,
  alone,
  withWindow,
  threshold,
}: {
  view: WindowView;
  alone: number;
  withWindow: number;
  threshold: number;
}) {
  const { steps, pattern } = view;
  const side = (value: number) => (value >= threshold ? 'above the threshold' : 'below the threshold');
  return (
    <section className="window">
      <div className="card-head">
        <h3>3-command window</h3>
        {caughtByWindow(alone, withWindow, threshold) && <CaughtByWindow />}
      </div>
      <p className="muted small">The model scores each command together with the two before it in the same session.</p>
      <ol className="window-steps">
        {[2, 1, 0].map((back) => (
          <Step key={back} back={back} step={steps[steps.length - 1 - back]} />
        ))}
      </ol>
      <div className="stats stats-3">
        <Stat label="Score on its own" value={score(alone)} note={side(alone)} />
        <Stat label="Score in the window" value={score(withWindow)} note={side(withWindow)} />
        <Stat label="Threshold" value={score(threshold)} />
      </div>
      <p>{effect(alone, withWindow, threshold, steps.length - 1)}</p>
      <h3>Pattern across the window</h3>
      {pattern.length === 0 ? (
        <p className="muted">No window measure is far from normal here.</p>
      ) : (
        <ul className="window-pattern">
          {pattern.map((f) => (
            <li key={f.feature} title={f.feature}>
              <span>{PATTERN_TEXT[f.feature] ?? f.feature}</span>
              <span className="muted small">
                {f.constant_in_training ? 'never seen in training' : `+${f.z_score.toFixed(1)} σ`}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
