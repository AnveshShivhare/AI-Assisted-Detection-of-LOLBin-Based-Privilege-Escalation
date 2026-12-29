import { ArrowRight } from 'lucide-react';
import type { ServerStatus } from '../api-types';
import { OPERATING_POINT_LABEL, OPERATING_POINTS } from '../core/types';
import { day, DETECTOR_NAME, percent, score, size, whole } from '../ui/format';
import { Card, CopyButton, DataTable, Details, PageHeader, ProvenanceBadge, Stat } from '../ui/parts';

const PIPELINE = [
  ['Raw auditd', 'SYSCALL, EXECVE, CWD and PATH records'],
  ['Correlate', 'one event per successful execve'],
  ['Session window', 'the last 3 commands of the same audit session'],
  ['Features', 'text, lineage, privilege and structure'],
  ['Frozen model', 'Isolation Forest and Extended IF scores'],
  ['Triage', 'offline ATT&CK rules or Gemini'],
  ['SIEM', 'JSON lines, webhook and live feed'],
];

const INVARIANTS = [
  ['The model never refits', 'Only cli:train can fit. A loaded bundle is frozen and calling fit() throws.'],
  ['Labels stay out', 'Raw logs carry no labels. The manifest opens after every score and verdict is hashed.'],
  ['Real data only', 'Models, labels and live events must be tagged REAL_AUDITD. Anything else is refused.'],
  ['The LLM cannot change a score', 'Scores come from the detector. A reply that tries to restate one is discarded.'],
  ['People decide', 'Alerts carry advice. Nothing here can act on a host.'],
];

export function ArchitectureView({ status }: { status: ServerStatus }) {
  const { bundle } = status;
  return (
    <>
      <PageHeader title="Architecture" lead="How a log line becomes an alert, and which model is doing the scoring." />
      <Card title="Pipeline">
        <ol className="pipeline">
          {PIPELINE.map(([name, text], i) => (
            <li key={name}>
              <strong>{name}</strong>
              <span className="muted small">{text}</span>
              {i < PIPELINE.length - 1 && <ArrowRight size={16} aria-hidden />}
            </li>
          ))}
        </ol>
      </Card>
      <Card title="Rules the code enforces">
        <dl className="invariants">
          {INVARIANTS.map(([name, text]) => (
            <div key={name}>
              <dt>{name}</dt>
              <dd>{text}</dd>
            </div>
          ))}
        </dl>
      </Card>
      {bundle && (
        <Card
          title="Frozen model"
          aside={<ProvenanceBadge value={bundle.provenance} />}
        >
          <div className="stats">
            <Stat label="Commands used to fit" value={whole(bundle.training.fit_events)} note="benign only" />
            <Stat label="Used to set thresholds" value={whole(bundle.training.calibration_events)} />
            <Stat label="Trees per detector" value={bundle.forests.iforest.trees} note={`${bundle.forests.iforest.subsample} commands each`} />
            <Stat label="Features" value={bundle.features.length} />
          </div>
          <dl className="facts">
            <div>
              <dt>Method</dt>
              <dd>{bundle.paradigm}</dd>
            </div>
            <div>
              <dt>File</dt>
              <dd>
                {bundle.name}, {size(bundle.size_bytes)}, trained {day(bundle.created_at)}
              </dd>
            </div>
            <div>
              <dt>Source</dt>
              <dd>{bundle.training.source_file}</dd>
            </div>
            <div>
              <dt>SHA-256</dt>
              <dd className="hash">
                <code>{bundle.sha256}</code> <CopyButton text={bundle.sha256} />
              </dd>
            </div>
          </dl>
          <h3>Thresholds</h3>
          <DataTable
            head={['Target', 'Isolation Forest', 'FPR on calibration', 'Extended IF', 'FPR on calibration ']}
            rows={OPERATING_POINTS.map((op) => {
              const [a, b] = [bundle.thresholds.iforest[op], bundle.thresholds.eif[op]];
              return [
                OPERATING_POINT_LABEL[op] + (a.resolvable ? '' : ' (too few commands to measure)'),
                score(a.threshold),
                percent(a.calibration_fpr, 2),
                score(b.threshold),
                percent(b.calibration_fpr, 2),
              ];
            })}
          />
          <Details summary={`All ${bundle.features.length} features`}>
            <DataTable
              head={['Feature', 'Benign mean', 'Benign spread']}
              rows={bundle.features.map((f) => [
                <code key="f">{f.name}</code>,
                f.benign_mean.toFixed(3),
                f.constant ? 'never varied' : f.benign_std.toFixed(3),
              ])}
            />
          </Details>
          <Details summary={`${bundle.variants.length} trained variants`}>
            <DataTable head={['Variant', 'Window', 'Scope', 'Features']} rows={bundle.variants.map((v) => [v.label, v.window, v.scope, v.features])} />
            <p className="muted small">
              {DETECTOR_NAME.eif} uses fully extended cuts (level {bundle.forests.eif.extension_level}). The other variants exist only for
              the ablation study.
            </p>
          </Details>
        </Card>
      )}
    </>
  );
}
