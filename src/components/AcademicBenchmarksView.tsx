import React, { useState } from 'react';
import { BarChart3, Loader2, RefreshCw } from 'lucide-react';
import type { EvaluationReport } from '../lib/pipeline/types';

export interface BenchmarksApiPayload {
  real_auditd: EvaluationReport | null;
  synthetic: EvaluationReport | null;
  legacy_summary: Record<string, any> | null;
  summary: Record<string, any> | null;
  figures: {
    isolated_vs_sliding_window: boolean;
    tier_performance_benchmark: boolean;
  };
}

interface AcademicBenchmarksViewProps {
  data: BenchmarksApiPayload | null;
  loading: boolean;
  onRefresh: () => void;
}

type ProvenanceTab = 'real_auditd' | 'synthetic';
type ExperimentTab = 'exp1' | 'exp2' | 'exp3' | 'limits';

function DataTable({
  rows,
  columns,
}: {
  rows: Array<Record<string, any>>;
  columns: string[];
}) {
  if (!rows || rows.length === 0) return null;
  return (
    <div className="overflow-x-auto rounded-xl border border-white/[0.08]">
      <table className="w-full border-collapse text-left text-xs">
        <thead className="border-b border-white/[0.08] bg-[#0B111D] text-[11px] font-medium text-slate-400">
          <tr>
            {columns.map((col) => (
              <th key={col} className="whitespace-nowrap px-4 py-2.5">
                {col}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-white/[0.05] bg-[#111827]">
          {rows.map((row, idx) => (
            <tr key={idx} className="transition-colors hover:bg-white/[0.03]">
              {columns.map((col) => (
                <td key={col} className="px-4 py-2.5 font-mono tabular-nums text-slate-200">
                  {row[col] !== undefined && row[col] !== null ? String(row[col]) : '—'}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export const AcademicBenchmarksView: React.FC<AcademicBenchmarksViewProps> = ({
  data,
  loading,
  onRefresh,
}) => {
  const [provenanceTab, setProvenanceTab] = useState<ProvenanceTab>(
    data?.real_auditd ? 'real_auditd' : 'synthetic'
  );
  const [activeTab, setActiveTab] = useState<ExperimentTab>('exp1');

  if (loading) {
    return (
      <div className="kestrel-surface flex items-center gap-2.5 rounded-2xl p-10 text-sm text-slate-300">
        <Loader2 className="h-4 w-4 animate-spin text-teal-400" />
        Loading segregated benchmark reports…
      </div>
    );
  }

  const realReport = data?.real_auditd || null;
  const synReport = data?.synthetic || null;
  const legacySummary = data?.legacy_summary || null;

  const activeReport: EvaluationReport | null =
    provenanceTab === 'real_auditd' ? realReport : synReport;

  const exp1 = activeReport?.experiment1_isolated_vs_window || legacySummary?.experiment1_isolated_vs_window || [];
  const exp1b = activeReport?.experiment1b_window_size_ablation || legacySummary?.experiment1b_window_size_ablation || [];
  const exp2 = activeReport?.experiment2_tiers || legacySummary?.experiment2_tiers || [];
  const exp2Techniques = activeReport?.experiment2_techniques || [];
  const exp3 = activeReport?.experiment3_supervised_comparison || legacySummary?.experiment3_supervised_comparison || [];
  const exp4 = activeReport?.experiment4_llm_attribution_sample || legacySummary?.experiment4_llm_attribution_sample || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-xl font-semibold tracking-tight text-slate-50">
            <BarChart3 className="h-5 w-5 text-teal-400" />
            Evaluation &amp; Grounding Benchmarks
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Real Ubuntu VM <code className="font-mono text-slate-300">auditd</code> evaluations are
            permanently segregated from legacy <code className="font-mono text-slate-300">SYNTHETIC</code>{' '}
            reference benchmarks.
          </p>
        </div>

        <button
          type="button"
          onClick={onRefresh}
          className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.12] bg-white/[0.04] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-teal-400/40 hover:bg-teal-400/10 hover:text-teal-200 whitespace-nowrap shrink-0"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Reload Reports
        </button>
      </div>

      {/* Provenance Toggle */}
      <div
        role="group"
        aria-label="Evaluation Dataset Provenance"
        className="inline-flex flex-wrap items-center gap-1 rounded-xl bg-[#0D131F] p-1 ring-1 ring-white/[0.08]"
      >
        <button
          type="button"
          onClick={() => setProvenanceTab('real_auditd')}
          aria-pressed={provenanceTab === 'real_auditd'}
          className={`rounded-lg px-3.5 py-1.5 text-xs font-medium transition whitespace-nowrap ${
            provenanceTab === 'real_auditd'
              ? 'bg-[#172235] text-teal-200 ring-1 ring-white/[0.08]'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          Real Linux Auditd Evaluation {realReport ? '(Loaded)' : '(Pending Captures)'}
        </button>
        <button
          type="button"
          onClick={() => setProvenanceTab('synthetic')}
          aria-pressed={provenanceTab === 'synthetic'}
          className={`rounded-lg px-3.5 py-1.5 text-xs font-medium transition whitespace-nowrap ${
            provenanceTab === 'synthetic'
              ? 'bg-[#172235] text-teal-200 ring-1 ring-white/[0.08]'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          Legacy Synthetic Reference (SYNTHETIC)
        </button>
      </div>

      {provenanceTab === 'real_auditd' && !realReport ? (
        <section className="kestrel-surface space-y-4 rounded-2xl p-6">
          <div>
            <h3 className="text-base font-semibold text-slate-50">
              No Real Linux Auditd Evaluation Report Found Yet
            </h3>
            <p className="mt-1 max-w-2xl text-sm text-slate-400">
              To maintain scientific integrity, synthetic numbers are never shown as real-world
              results. Complete the three steps below on your isolated Ubuntu lab VM to populate
              this view with genuine kernel telemetry metrics.
            </p>
          </div>
          <ol className="list-decimal space-y-2.5 pl-5 text-xs text-slate-300">
            <li>
              Run{' '}
              <code className="font-mono text-teal-300">
                sudo bash simulators/linux/capture_lab_kit.sh --out ./captures
              </code>{' '}
              inside your snapshot-restorable Ubuntu VM and copy the exported{' '}
              <code className="font-mono">.log</code> files and{' '}
              <code className="font-mono">evaluation_manifest.json</code> into{' '}
              <code className="font-mono">data/real/</code>.
            </li>
            <li>
              Freeze your real benign baseline:{' '}
              <code className="font-mono text-teal-300">
                npm run cli:train -- --input data/real/benign_baseline.log --provenance REAL_AUDITD
              </code>
            </li>
            <li>
              Run the full 4-experiment evaluation suite:{' '}
              <code className="font-mono text-teal-300">
                npm run cli:evaluate -- --manifest data/real/evaluation_manifest.json --bundle models/real_auditd_bundle.json
              </code>
            </li>
          </ol>
        </section>
      ) : (
        <div className="kestrel-surface space-y-5 rounded-2xl p-5 sm:p-6">
          {/* Unboxed Report Metadata Strip */}
          {activeReport && (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-white/[0.07] pb-3.5 text-xs text-slate-400">
              <span
                className={
                  activeReport.provenance === 'REAL_AUDITD'
                    ? 'font-semibold text-emerald-400'
                    : 'font-semibold text-amber-300'
                }
              >
                {activeReport.provenance}
              </span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="font-mono text-slate-200">{activeReport.bundle_name}</span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="tabular-nums">
                Zero-Refit: {activeReport.zero_refit_verified ? 'Verified' : 'Failed'}
              </span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="tabular-nums">
                Leakage Audit: {activeReport.label_leakage_audit.passed ? '0 leaked keys' : 'Failed'}
              </span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="font-mono tabular-nums text-slate-200">
                Benign Holdout FPR@0.50: {activeReport.heldout_benign_distribution.fpr_at_050.toFixed(4)}
              </span>
            </div>
          )}

          {/* Experiment Tabs */}
          <div
            role="tablist"
            aria-label="Academic Benchmark Experiments"
            className="flex flex-wrap gap-1 border-b border-white/[0.07]"
          >
            {(
              [
                { id: 'exp1', label: 'Sequence Window Ablation' },
                { id: 'exp2', label: 'Tiers & GTFOBins Matrix' },
                { id: 'exp3', label: 'Supervised Contrast & SOC Audit' },
                { id: 'limits', label: 'Honest Limitations' },
              ] as const
            ).map((tab) => {
              const selected = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setActiveTab(tab.id)}
                  className={`-mb-px border-b-2 px-4 py-2.5 text-xs font-semibold transition sm:text-sm whitespace-nowrap ${
                    selected
                      ? 'border-teal-400 text-teal-200'
                      : 'border-transparent text-slate-400 hover:border-white/[0.15] hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          {activeTab === 'exp1' && (
            <div role="tabpanel" className="space-y-5">
              <div>
                <h3 className="text-base font-semibold text-slate-50">
                  Experiment 1: Isolated Commands vs. Sliding Sequence Windows
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">
                  Validates the Springer (2026) finding that sliding command windows capture
                  multi-step privilege escalation context missed by isolated single-command analysis.
                </p>
              </div>

              <DataTable
                rows={exp1}
                columns={['Mode', 'Precision', 'Recall', 'F1-Score', 'FPR', 'Latency/Ev (ms)']}
              />

              {exp1b.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-sm font-semibold text-slate-200">
                    Window Size Sensitivity Ablation (N = 3, 4, 5)
                  </h4>
                  <DataTable
                    rows={exp1b}
                    columns={[
                      'Window Size',
                      'Precision',
                      'Recall',
                      'F1-Score',
                      'FPR',
                      'Latency/Ev (ms)',
                      'Operational Trade-off',
                    ]}
                  />
                </div>
              )}

              {activeReport?.context_amplification_check && (
                <div className="kestrel-inset space-y-1 rounded-xl p-4 text-xs text-slate-300">
                  <p className="font-semibold text-slate-100">
                    Contextual Amplification Check ({activeReport.context_amplification_check.probe_command})
                  </p>
                  <p className="font-mono tabular-nums text-teal-300">
                    Isolated median: {activeReport.context_amplification_check.isolated_median_score.toFixed(4)}
                    {' · '}
                    In-chain peak: {activeReport.context_amplification_check.in_chain_peak_score.toFixed(4)}
                    {' · '}
                    Delta: {activeReport.context_amplification_check.delta >= 0 ? '+' : ''}
                    {activeReport.context_amplification_check.delta.toFixed(4)}
                  </p>
                  <p className="text-slate-400">{activeReport.context_amplification_check.note}</p>
                </div>
              )}

              {provenanceTab === 'synthetic' && data?.figures.isolated_vs_sliding_window && (
                <figure className="rounded-xl bg-white p-4">
                  <img
                    src="/api/results-assets/isolated_vs_sliding_window.png"
                    alt="Legacy synthetic ablation chart comparing isolated commands and sliding windows"
                    referrerPolicy="no-referrer"
                    className="mx-auto max-h-[420px] w-auto rounded object-contain"
                  />
                  <figcaption className="mt-2.5 text-center text-xs text-slate-600">
                    Legacy SYNTHETIC Figure 1: Isolated Commands vs. Sliding Window Ablation
                  </figcaption>
                </figure>
              )}
            </div>
          )}

          {activeTab === 'exp2' && (
            <div role="tabpanel" className="space-y-5">
              <div>
                <h3 className="text-base font-semibold text-slate-50">
                  Experiment 2: Attack Complexity Tiers &amp; Per-Technique Breakdown
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">
                  Tests the SLR (2026) hypothesis across Tier 1 (overt), Tier 2 (chained), and
                  Tier 3 (obfuscated) attacks on the frozen unsupervised Isolation Forest.
                </p>
              </div>

              <DataTable
                rows={exp2}
                columns={[
                  'Attack Evaluation Tier',
                  'Attack Events',
                  'Benign Test (Fold)',
                  'Precision',
                  'Recall',
                  'F1-Score',
                  'Tier FPR',
                  'Mean TTD (cmds)',
                  'Mean TTD (sec)',
                ]}
              />

              {exp2Techniques.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-sm font-semibold text-slate-200">
                    Per-Technique GTFOBins Detection Matrix
                  </h4>
                  <DataTable
                    rows={exp2Techniques}
                    columns={[
                      'Technique',
                      'Tier',
                      'MITRE ID',
                      'Events',
                      'Flagged',
                      'Recall',
                      'Peak Score',
                      'Mean Score',
                      'Status',
                    ]}
                  />
                </div>
              )}

              {provenanceTab === 'synthetic' && data?.figures.tier_performance_benchmark && (
                <figure className="rounded-xl bg-white p-4">
                  <img
                    src="/api/results-assets/tier_performance_benchmark.png"
                    alt="Legacy synthetic tier performance chart"
                    referrerPolicy="no-referrer"
                    className="mx-auto max-h-[420px] w-auto rounded object-contain"
                  />
                  <figcaption className="mt-2.5 text-center text-xs text-slate-600">
                    Legacy SYNTHETIC Figure 2: Performance Across Attack Complexity Tiers
                  </figcaption>
                </figure>
              )}
            </div>
          )}

          {activeTab === 'exp3' && (
            <div role="tabpanel" className="space-y-5">
              <div>
                <h3 className="text-base font-semibold text-slate-50">
                  Experiment 3: Unsupervised vs. Supervised Contrast (Stamp 2022)
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">
                  Decision Tree and Random Forest (SMOTE + balanced class weights) trained strictly
                  on Tier 1 attacks and evaluated on unseen Tier 2 &amp; Tier 3 behaviors, compared
                  against the zero-shot frozen Isolation Forest.
                </p>
              </div>

              <DataTable
                rows={exp3}
                columns={[
                  'Model Architecture',
                  'Precision',
                  'Recall',
                  'F1-Score',
                  'FPR',
                  'Evaluation Scope',
                ]}
              />

              {exp4.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-sm font-semibold text-slate-200">
                    Experiment 4: Zero-Shot SOC Attribution Audit (Stripped Payloads)
                  </h4>
                  <DataTable
                    rows={exp4}
                    columns={[
                      'Process',
                      'Command Sample',
                      'Ground Truth Technique',
                      'LLM Verdict',
                      'Attributed Technique',
                      'MITRE ID',
                      'Confidence',
                    ]}
                  />
                </div>
              )}
            </div>
          )}

          {activeTab === 'limits' && (
            <div role="tabpanel" className="space-y-4">
              <div>
                <h3 className="text-base font-semibold text-slate-50">
                  Documented Detection Gaps &amp; Architectural Boundaries
                </h3>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">
                  Transparent reporting of missed techniques and low-signal reconnaissance limits
                  without artificial score overrides or keyword hardcoding.
                </p>
              </div>

              {activeReport?.honest_limitations?.technique_misses &&
              activeReport.honest_limitations.technique_misses.length > 0 ? (
                <div className="space-y-2">
                  {activeReport.honest_limitations.technique_misses.map((miss, idx) => (
                    <div
                      key={idx}
                      className="rounded-xl border border-amber-400/25 bg-amber-500/[0.08] p-4 text-xs text-amber-100"
                    >
                      <p className="font-semibold">
                        Missed ({miss.tier}): {miss.technique} · Peak score {miss.peak_score.toFixed(4)}
                      </p>
                      <p className="mt-1 leading-relaxed text-amber-200/85">{miss.diagnosis}</p>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="kestrel-inset rounded-xl p-4 text-xs leading-relaxed text-slate-300">
                  No primary Tier 1–3 techniques were completely missed in this evaluation run.
                  Prior real-VM findings (e.g.{' '}
                  <code className="font-mono text-teal-300">awk BEGIN {'{system(...)}'}</code>{' '}
                  scoring under 0.50 before inline-exec feature extraction) should be re-verified
                  against fresh Ubuntu VM captures after running{' '}
                  <code className="font-mono text-teal-300">cli:evaluate</code>.
                </div>
              )}

              {activeReport?.honest_limitations?.recon_stress_summary && (
                <div className="kestrel-inset space-y-1.5 rounded-xl p-4 text-xs text-slate-300">
                  <p className="font-semibold text-slate-100">
                    Low-Signal Reconnaissance Stress Test (Shoeb et al., 2026 Boundary)
                  </p>
                  <p className="font-mono tabular-nums text-teal-300">
                    Flagged: {activeReport.honest_limitations.recon_stress_summary.flagged} /{' '}
                    {activeReport.honest_limitations.recon_stress_summary.events} · Peak score:{' '}
                    {activeReport.honest_limitations.recon_stress_summary.peak_score.toFixed(4)}
                  </p>
                  <p className="text-slate-400">
                    {activeReport.honest_limitations.recon_stress_summary.baseline_note}
                  </p>
                  {activeReport.honest_limitations.recon_stress_summary.recon_ablation_recall && (
                    <p className="font-mono tabular-nums text-slate-400">
                      Recon-diversity ablation: Recall=
                      {activeReport.honest_limitations.recon_stress_summary.recon_ablation_recall},
                      Benign Holdout FPR=
                      {activeReport.honest_limitations.recon_stress_summary.recon_ablation_benign_fpr}
                    </p>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
