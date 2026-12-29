import { Download } from 'lucide-react';
import { useEffect, useState, type ReactNode } from 'react';
import type { DetectorId } from '../core/types';
import type { EvaluationReport } from '../eval/evaluate';
import { findings } from '../eval/report';
import { api, messageOf } from '../ui/api';
import { Legend, RateBars, type RateBar, type SeriesKey } from '../ui/charts';
import { day, DETECTOR_NAME, outOf, percent, score, whole } from '../ui/format';
import { Card, DataTable, Details, Notice, PageHeader, ProvenanceBadge, Stat } from '../ui/parts';

const DETECTORS: DetectorId[] = ['iforest', 'eif'];
const DETECTOR_LEGEND = DETECTORS.map((d) => ({ key: d as SeriesKey, label: DETECTOR_NAME[d] }));

function Experiment({ n, title, lines, children }: { n: number; title: string; lines: string[]; children: ReactNode }) {
  return (
    <Card title={`${n}. ${title}`} className="experiment">
      <ul className="findings">
        {lines.map((l) => (
          <li key={l}>{l.replaceAll('`', '')}</li>
        ))}
      </ul>
      {children}
    </Card>
  );
}

function CaptureSteps() {
  return (
    <Card title="Getting final figures">
      <ol className="steps">
        <li>
          Record the attack scenarios on the Ubuntu VM and export them. The steps are in <code>capture_kit/README.md</code>.
        </li>
        <li>
          Put <code>attacks.log</code> and <code>manifest.json</code> in <code>data/real/</code>. Labels belong only in the manifest.
        </li>
        <li>
          Run <code>npm run cli:evaluate</code>. If you also recorded a new <code>benign.log</code>, run <code>npm run cli:train</code> first.
        </li>
        <li>Restart the server and reload this page.</li>
      </ol>
    </Card>
  );
}

function pair<T extends { detector: DetectorId }>(rows: T[], value: (row: T) => RateBar['value']): RateBar[] {
  return rows.map((r) => ({ series: r.detector, name: DETECTOR_NAME[r.detector], value: value(r) }));
}

function Report({ report }: { report: EvaluationReport }) {
  const { experiment1: e1, experiment2: e2, experiment3: e3, experiment4: e4 } = report;
  const read = findings(report);
  const at1 = (d: DetectorId) => e2.operating_points.find((p) => p.detector === d && p.operating_point === 'fpr_1pct')!;
  const labels = <T extends { label: string }>(rows: T[]) => [...new Set(rows.map((r) => r.label))];
  const matched = e3.rows.filter((r) => r.setting === 'matched 1% hold-out FPR');
  const seriesOf = (model: string): SeriesKey =>
    model === 'Isolation Forest' ? 'iforest' : model === 'Extended Isolation Forest' ? 'eif' : 'supervised';

  return (
    <>
      {report.submission_ready ? (
        <Notice>Full capture, with no label text in the raw logs. These figures are ready to cite.</Notice>
      ) : (
        <Notice tone="warning">
          <strong>Not ready to cite as final results.</strong>
          <ul>
            {report.blockers.map((b) => (
              <li key={b}>{b}</li>
            ))}
          </ul>
        </Notice>
      )}
      <div className="stats">
        <Stat label="Attack scenarios" value={whole(report.data.scenarios)} note={`${whole(report.data.attack_events)} commands`} />
        <Stat label="Held-out benign commands" value={whole(report.data.holdout_events)} note="never read in training" />
        {DETECTORS.map((d) => (
          <Stat
            key={d}
            label={`${DETECTOR_NAME[d]}, scenarios caught`}
            value={percent(at1(d).scenario_tpr.rate, 0)}
            note={`${percent(at1(d).holdout_fpr.rate, 2)} false positives`}
          />
        ))}
      </div>

      <Experiment n={1} title="Does session context help, and does padding hide an attack?" lines={read.exp1}>
        <h3>Attack commands caught, by window</h3>
        <Legend items={DETECTOR_LEGEND} />
        <RateBars rows={labels(e1.windows).map((label) => ({ label, bars: pair(e1.windows.filter((w) => w.label === label), (w) => w.event_recall) }))} />
        <Details summary="Table: windows">
          <DataTable
            head={['Window', 'Detector', 'Hold-out FPR', 'Scenarios', 'Commands', 'Follow-up score alone', 'In chain']}
            rows={e1.windows.map((w) => [
              w.label,
              DETECTOR_NAME[w.detector],
              percent(w.holdout_fpr.rate, 2),
              outOf(w.scenario_recall),
              outOf(w.event_recall),
              score(w.follow_up.score_alone),
              score(w.follow_up.score_in_chain),
            ])}
          />
        </Details>
        <Details summary="Table: benign padding">
          <DataTable
            head={['Window', 'Detector', 'Harmless commands added', 'Scenarios', 'Follow-up commands', 'Follow-up mean score']}
            rows={e1.padding.map((p) => [
              p.label,
              DETECTOR_NAME[p.detector],
              p.padding_commands,
              outOf(p.scenario_recall),
              outOf(p.follow_up_recall),
              score(p.follow_up_mean_score),
            ])}
          />
        </Details>
      </Experiment>

      <Experiment n={2} title="What does each threshold catch, and what does it cost?" lines={read.exp2}>
        <h3>Scenarios caught at 1% FPR, by tier</h3>
        <Legend items={DETECTOR_LEGEND} />
        <RateBars rows={labels(e2.by_category).map((label) => ({ label, bars: pair(e2.by_category.filter((c) => c.label === label), (c) => c.scenario_recall) }))} />
        <h3>Operating points</h3>
        <DataTable
          head={['Detector', 'Target', 'Threshold', 'Hold-out FPR', 'False alerts per 10k', 'Scenarios', 'Commands', 'Precision', 'F1']}
          rows={e2.operating_points.map((p) => [
            DETECTOR_NAME[p.detector],
            p.label + (p.target_measurable ? '' : ' *'),
            score(p.threshold),
            percent(p.holdout_fpr.rate, 2),
            p.false_alerts_per_10k === null ? '–' : whole(Math.round(p.false_alerts_per_10k)),
            outOf(p.scenario_tpr),
            outOf(p.event_tpr),
            percent(p.precision),
            score(p.f1),
          ])}
        />
        {e2.operating_points.some((p) => !p.target_measurable) && (
          <p className="muted small">* Too few calibration commands to measure this rate.</p>
        )}
        <Details summary="Table: techniques">
          <DataTable
            head={['Technique', 'ATT&CK', 'Detector', 'Scenarios', 'Commands', 'Precision', 'F1', 'Commands to detect']}
            rows={e2.by_technique.map((t) => [
              t.technique,
              t.mitre_id,
              DETECTOR_NAME[t.detector],
              outOf(t.scenario_recall),
              outOf(t.event_recall),
              percent(t.precision),
              score(t.f1),
              t.median_commands_to_detect ?? '–',
            ])}
          />
        </Details>
        <Details summary="Table: benign score drift">
          <DataTable
            head={['Detector', 'Benign set', 'Commands', 'Median', 'p95', 'p99', 'Max']}
            rows={e2.distribution.flatMap((d) =>
              ([['Calibration', d.calibration], ['Hold-out', d.holdout]] as const).map(([name, s]) => [
                DETECTOR_NAME[d.detector],
                name,
                whole(s.count),
                score(s.median),
                score(s.p95),
                score(s.p99),
                score(s.max),
              ])
            )}
          />
        </Details>
        <Details summary="Table: effect of structural cues">
          <DataTable
            head={['Detector', 'Structural cues', 'awk scenarios', 'awk exploit commands', 'All attack commands', 'Hold-out FPR']}
            rows={e2.cue_impact.map((c) => [
              DETECTOR_NAME[c.detector],
              c.structural_cues ? 'with' : 'without',
              outOf(c.awk_scenario_recall),
              outOf(c.awk_exploit_event_recall),
              outOf(c.all_event_recall),
              percent(c.holdout_fpr.rate, 2),
            ])}
          />
        </Details>
      </Experiment>

      <Experiment n={3} title="Novelty detection or supervised learning?" lines={read.exp3}>
        <p>
          Supervised models learned from {whole(e3.tier1_training_events)} Tier 1 attack commands. Their Tier 1 bars are training data, not
          detection. Thresholds are set so each model gives at most 1% false positives, or as
          close as it can get.
        </p>
        <Legend items={[...DETECTOR_LEGEND, { key: 'supervised', label: 'Supervised models' }]} />
        <div className="grid-3">
          {(['tier1', 'tier2', 'tier3'] as const).map((tier, i) => (
            <div key={tier}>
              <h3>
                Tier {i + 1} {tier === 'tier1' ? 'commands' : 'commands, unseen'}
              </h3>
              <RateBars
                rows={matched.map((r) => ({
                  label:
                    r.model.replace('Extended Isolation Forest', 'Extended IF') +
                    (r.holdout_fpr.rate! > 0.01 ? ` (at ${percent(r.holdout_fpr.rate)} false positives)` : ''),
                  bars: [{ series: seriesOf(r.model), name: r.model, value: r[tier].events }],
                }))}
              />
            </div>
          ))}
        </div>
        <Details summary="Table: all models and thresholds">
          <DataTable
            head={['Model', 'Threshold', 'Hold-out FPR', 'Tier 1', 'Tier 2', 'Tier 3']}
            rows={e3.rows.map((r) => [
              r.model,
              r.setting,
              percent(r.holdout_fpr.rate, 2),
              outOf(r.tier1.events) + (r.paradigm === 'supervised' ? ' seen' : ''),
              outOf(r.tier2.events),
              outOf(r.tier3.events),
            ])}
          />
        </Details>
      </Experiment>

      <Experiment n={4} title="Are explanations faithful, safe and fast?" lines={read.exp4}>
        <p>
          {whole(e4.leakage.payloads_checked)} triage payloads were checked for ground truth.{' '}
          {e4.leakage.leaks.length === 0 ? 'None was found.' : `Found: ${e4.leakage.leaks.join('; ')}.`}
        </p>
        <DataTable
          head={['Engine', 'Answers', 'Faithful', 'ATT&CK exact', 'Injection: verdict held', 'Injection: flagged', 'Median ms', 'p95 ms']}
          rows={e4.engines.map((e) => [
            e.engine,
            e.status === 'evaluated' ? whole(e.answered) : 'not evaluated',
            outOf(e.faithful),
            outOf(e.mitre_exact),
            outOf(e.injection_verdict_held),
            outOf(e.injection_flag_raised),
            e.median_latency_ms?.toFixed(2) ?? '–',
            e.p95_latency_ms?.toFixed(2) ?? '–',
          ])}
        />
        <p className="muted small">
          Faithful means every PID, UID, path, binary and technique in the summary appears in the telemetry. The offline rules copy these
          values, so they score 100% by design.
        </p>
        {e4.injection_cases.length > 0 && (
          <Details summary="Table: prompt-injection cases">
            <DataTable
              head={['Case', 'Command', 'Score', 'Offline verdict', 'Flagged', 'LLM verdict']}
              rows={e4.injection_cases.map((c) => [
                c.scenario,
                <code key="c">{c.command}</code>,
                score(c.anomaly_score),
                c.offline_verdict,
                c.offline_flagged ? 'yes' : 'no',
                c.llm_verdict ?? '–',
              ])}
            />
          </Details>
        )}
      </Experiment>

      <Card title="Limits">
        <ul className="findings">
          <li>
            This hold-out cannot resolve a false-positive rate below {percent(1 / report.data.holdout_events, 3)}. Rates such as 10⁻⁶ need
            millions of benign commands.
          </li>
          <li>One lab host and one operator. Other hosts need their own calibration.</li>
          <li>Only successful execve calls are scored. Shell builtins and redirects are invisible.</li>
          <li>An attacker who opens a new session starts with an empty window.</li>
        </ul>
      </Card>
    </>
  );
}

export function BenchmarksView() {
  /** Undefined while loading, null when no report has been written yet. */
  const [report, setReport] = useState<EvaluationReport | null>();
  const [error, setError] = useState('');
  useEffect(() => {
    api.report().then(setReport, (e) => setError(messageOf(e)));
  }, []);
  return (
    <>
      <PageHeader
        title="Benchmarks"
        lead={report ? `Generated ${day(report.generated_at)} with ${report.bundle.name}` : 'Four experiments, run by npm run cli:evaluate.'}
      >
        {report && (
          <>
            <ProvenanceBadge value={report.provenance} />
            {(['md', 'json'] as const).map((format) => (
              <a key={format} className="button" href={`/api/report/download?format=${format}`}>
                <Download size={14} aria-hidden /> .{format}
              </a>
            ))}
          </>
        )}
      </PageHeader>
      {error && <Notice tone="error">{error}</Notice>}
      {report === null && <Notice tone="warning">No report yet.</Notice>}
      {report !== undefined && !report?.submission_ready && <CaptureSteps />}
      {report && <Report report={report} />}
    </>
  );
}
