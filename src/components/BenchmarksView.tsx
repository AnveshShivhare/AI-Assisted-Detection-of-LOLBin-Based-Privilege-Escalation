import React, { useEffect, useState } from 'react';
import { Download, FileText } from 'lucide-react';
import type { BenchmarkReport } from '../core/types';

interface ReportsResponse {
  real_auditd: BenchmarkReport | null;
  synthetic: BenchmarkReport | null;
  markdown_available: { real_auditd: boolean; synthetic: boolean };
}

export const BenchmarksView: React.FC = () => {
  const [reports, setReports] = useState<ReportsResponse | null>(null);
  const [tab, setTab] = useState<'real_auditd' | 'synthetic'>('real_auditd');

  useEffect(() => {
    fetch('/api/reports')
      .then((r) => r.json())
      .then((data: ReportsResponse) => {
        setReports(data);
        if (!data.real_auditd && data.synthetic) setTab('synthetic');
      })
      .catch(() => {});
  }, []);

  const active = tab === 'real_auditd' ? reports?.real_auditd : reports?.synthetic;

  return (
    <div className="space-y-5">
      {/* Strictly Segregated Provenance Tabs */}
      <div className="panel-surface p-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <button
            onClick={() => setTab('real_auditd')}
            className={`px-3.5 py-2 text-xs font-semibold border transition-colors cursor-pointer ${
              tab === 'real_auditd'
                ? 'bg-emerald-700 border-emerald-700 text-white'
                : 'bg-white border-slate-300 text-slate-700 hover:bg-slate-50'
            }`}
          >
            Real Linux Auditd Evaluation (REAL_AUDITD)
          </button>
          <button
            onClick={() => setTab('synthetic')}
            className={`px-3.5 py-2 text-xs font-semibold border transition-colors cursor-pointer ${
              tab === 'synthetic'
                ? 'bg-amber-700 border-amber-700 text-white'
                : 'bg-white border-slate-300 text-slate-700 hover:bg-slate-50'
            }`}
          >
            Legacy Synthetic Reference (SYNTHETIC)
          </button>
        </div>

        {active && (
          <div className="flex items-center gap-2">
            <a
              href={`/api/reports/download/${tab}/md`}
              className="inline-flex items-center gap-1.5 text-xs font-medium border border-slate-300 bg-white hover:bg-slate-50 px-3 py-1.5 text-slate-800"
            >
              <FileText className="w-3.5 h-3.5" />
              Download Report Markdown
            </a>
            <a
              href={`/api/reports/download/${tab}/json`}
              className="inline-flex items-center gap-1.5 text-xs font-medium border border-slate-300 bg-white hover:bg-slate-50 px-3 py-1.5 text-slate-800"
            >
              <Download className="w-3.5 h-3.5" />
              JSON
            </a>
          </div>
        )}
      </div>

      {!active ? (
        <div className="panel-surface p-10 text-center space-y-2">
          <h3 className="text-base font-bold text-slate-900">
            No {tab === 'real_auditd' ? 'REAL_AUDITD' : 'SYNTHETIC'} benchmark report yet
          </h3>
          <p className="text-xs text-slate-600 max-w-lg mx-auto">
            {tab === 'real_auditd'
              ? 'Capture real Ubuntu VM logs using capture_kit/, place them under data/real/, and run: npm run cli:train && npm run cli:evaluate'
              : 'Run npm run cli:evaluate -- --synthetic to generate the quarantined legacy synthetic reference report.'}
          </p>
        </div>
      ) : (
        <div className="space-y-5">
          {/* Header Metadata */}
          <div className="panel-surface p-4 flex flex-wrap justify-between gap-4 text-xs">
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Paradigm &amp; Integrity
              </div>
              <div className="font-bold text-slate-900 mt-0.5">{active.paradigm}</div>
              <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                SHA-256: {active.bundle_sha256.slice(0, 20)}… · zero-refit=
                {String(active.dataset_summary.zero_refit_verified)} · zero-leakage=
                {String(active.dataset_summary.zero_leakage_verified)}
              </div>
            </div>
            <div className="flex gap-6 tabular-nums">
              <div>
                <div className="text-[10px] uppercase text-slate-500">Train Benign</div>
                <div className="text-lg font-bold text-slate-900">
                  {active.dataset_summary.benign_train_count}
                </div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-slate-500">Holdout + Drift</div>
                <div className="text-lg font-bold text-slate-900">
                  {active.dataset_summary.benign_holdout_count +
                    active.dataset_summary.benign_drift_count}
                </div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-slate-500">Attack Events</div>
                <div className="text-lg font-bold text-rose-700">
                  {active.dataset_summary.attack_event_count}
                </div>
              </div>
            </div>
          </div>

          {/* EXP 1: Context Window & Benign-Padding Ablation */}
          <section className="panel-surface p-4 space-y-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">
                Experiment 1 — Context Window &amp; Benign-Padding Ablation
              </h3>
              <p className="text-xs text-slate-500">
                Isolated (N=1) vs. session-scoped windows (N=3, 4, 5) vs. host-wide flat window (Shoeb et al., 2026)
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse">
                <thead className="bg-slate-50 border-y border-slate-200 text-[11px] font-semibold uppercase text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Config</th>
                    <th className="px-2 py-2">Scope</th>
                    <th className="px-2 py-2 text-right">iForest F1</th>
                    <th className="px-2 py-2 text-right">EIF F1</th>
                    <th className="px-2 py-2 text-right">Isolated id</th>
                    <th className="px-2 py-2 text-right">Chained id</th>
                    <th className="px-3 py-2 text-right">Jump</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                  {active.exp1_context_ablation.window_configs.map((c) => (
                    <tr key={c.label}>
                      <td className="px-3 py-2 font-sans font-medium text-slate-900">{c.label}</td>
                      <td className="px-2 py-2 text-slate-600">{c.window_scope}</td>
                      <td className="px-2 py-2 text-right">{c.iforest_metrics.f1.toFixed(4)}</td>
                      <td className="px-2 py-2 text-right font-semibold">{c.eif_metrics.f1.toFixed(4)}</td>
                      <td className="px-2 py-2 text-right text-slate-600">
                        {c.isolated_id_mean_score.toFixed(3)}
                      </td>
                      <td className="px-2 py-2 text-right text-rose-700">
                        {c.chained_id_mean_score.toFixed(3)}
                      </td>
                      <td className="px-3 py-2 text-right font-semibold">
                        {c.score_jump_delta >= 0 ? `+${c.score_jump_delta.toFixed(3)}` : c.score_jump_delta.toFixed(3)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="pt-2 border-t border-slate-100">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1.5">
                Benign-Padding Chain Stress Test
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                {active.exp1_context_ablation.benign_padding_stress.padding_lengths.map((p) => (
                  <div key={p.padding_commands} className="panel-muted p-2.5 text-xs tabular-nums">
                    <div className="font-semibold text-slate-800">
                      +{p.padding_commands} Benign Pad Commands
                    </div>
                    <div className="font-mono text-[11px] text-slate-600 mt-1">
                      Unpadded {p.unpadded_recall.toFixed(3)} → Padded {p.padded_recall.toFixed(3)} (drop {p.recall_drop.toFixed(3)})
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* EXP 2: Operating-Point Calibration, Drift & Evasion */}
          <section className="panel-surface p-4 space-y-4">
            <div>
              <h3 className="text-sm font-bold text-slate-900">
                Experiment 2 — Operating-Point Calibration, Drift &amp; Evasion
              </h3>
              <p className="text-xs text-slate-500">
                Fixed empirical FPR targets (1.0%, 0.5%, 0.1%) countering base-rate false-positive flooding (Stamp, 2022)
              </p>
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {[
                { title: 'Isolation Forest (150 Trees)', rows: active.exp2_operating_point_and_evasion.iforest_operating_points },
                { title: 'Extended Isolation Forest (150 Oblique)', rows: active.exp2_operating_point_and_evasion.eif_operating_points },
              ].map((tbl) => (
                <div key={tbl.title} className="overflow-x-auto">
                  <div className="text-xs font-semibold text-slate-800 mb-1.5">{tbl.title}</div>
                  <table className="w-full text-[11px] text-left border-collapse">
                    <thead className="bg-slate-50 border-y border-slate-200 text-slate-500 uppercase">
                      <tr>
                        <th className="px-2 py-1.5">Operating Pt</th>
                        <th className="px-2 py-1.5 text-right">Thresh</th>
                        <th className="px-2 py-1.5 text-right">FPR</th>
                        <th className="px-2 py-1.5 text-right">FP/10k</th>
                        <th className="px-2 py-1.5 text-right">TPR</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                      {tbl.rows.map((r) => (
                        <tr key={r.operating_point}>
                          <td className="px-2 py-1.5 font-sans text-slate-800">{r.label}</td>
                          <td className="px-2 py-1.5 text-right">{r.threshold.toFixed(3)}</td>
                          <td className="px-2 py-1.5 text-right">{(r.empirical_benign_fpr * 100).toFixed(2)}%</td>
                          <td className="px-2 py-1.5 text-right">{r.false_alerts_per_10k_benign}</td>
                          <td className="px-2 py-1.5 text-right font-semibold">{(r.attack_tpr * 100).toFixed(1)}%</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ))}
            </div>

            {/* Per-Tier & Honest Boundaries */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 pt-2 border-t border-slate-100 text-xs">
              <div className="panel-muted p-3">
                <div className="font-semibold text-slate-900">Structural <code>awk</code> Subshell/Exec Check</div>
                <p className="text-slate-600 mt-1">
                  {active.exp2_operating_point_and_evasion.awk_structural_check.finding}
                </p>
              </div>
              <div className="panel-muted p-3">
                <div className="font-semibold text-slate-900">Low-Signal Reconnaissance Boundary</div>
                <p className="text-slate-600 mt-1">
                  {active.exp2_operating_point_and_evasion.low_signal_recon_boundary.honest_limitation}
                </p>
              </div>
            </div>
          </section>

          {/* EXP 3: Novelty vs. Supervised Contrast */}
          <section className="panel-surface p-4 space-y-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">
                Experiment 3 — Semi-Supervised Novelty vs. Supervised Contrast
              </h3>
              <p className="text-xs text-slate-500">
                Supervised DT/RF (+ SMOTE) trained strictly on Tier 1 + benign vs. unseen Tiers 2 &amp; 3
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse">
                <thead className="bg-slate-50 border-y border-slate-200 text-[11px] font-semibold uppercase text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Model</th>
                    <th className="px-2 py-2">Paradigm</th>
                    <th className="px-2 py-2 text-right">Tier 1 R</th>
                    <th className="px-2 py-2 text-right">Unseen T2 R</th>
                    <th className="px-2 py-2 text-right">Unseen T3 R</th>
                    <th className="px-2 py-2 text-right">Benign FPR</th>
                    <th className="px-3 py-2 text-right">Overall F1</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                  {active.exp3_novelty_vs_supervised.models.map((m) => (
                    <tr key={m.model_name}>
                      <td className="px-3 py-2 font-sans font-medium text-slate-900">{m.model_name}</td>
                      <td className="px-2 py-2 font-sans text-slate-600 text-[11px]">{m.paradigm}</td>
                      <td className="px-2 py-2 text-right">{(m.seen_tier1_recall * 100).toFixed(1)}%</td>
                      <td className="px-2 py-2 text-right">{(m.unseen_tier2_recall * 100).toFixed(1)}%</td>
                      <td className="px-2 py-2 text-right">{(m.unseen_tier3_recall * 100).toFixed(1)}%</td>
                      <td className="px-2 py-2 text-right">{(m.benign_fpr * 100).toFixed(2)}%</td>
                      <td className="px-3 py-2 text-right font-semibold">{m.overall_f1.toFixed(4)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="text-xs text-slate-600">{active.exp3_novelty_vs_supervised.takeaway}</p>
          </section>

          {/* EXP 4: Hardened SOC Triage, Prompt Injection & Latency */}
          <section className="panel-surface p-4 space-y-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">
                Experiment 4 — Triage Faithfulness, Prompt Injection &amp; Latency
              </h3>
              <p className="text-xs text-slate-500">
                Zero-leakage check ({active.exp4_triage_evaluation.zero_leakage_passed ? 'PASS' : 'FAIL'}) ·
                4 indirect prompt-injection payloads isolated inside <code>&lt;untrusted_telemetry&gt;</code>
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left border-collapse">
                <thead className="bg-slate-50 border-y border-slate-200 text-[11px] font-semibold uppercase text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Triage Engine</th>
                    <th className="px-2 py-2">Status</th>
                    <th className="px-2 py-2 text-right">Schema Valid</th>
                    <th className="px-2 py-2 text-right">Hallucinations</th>
                    <th className="px-2 py-2 text-right">Avg Latency</th>
                    <th className="px-3 py-2 text-right">Injection Flagged</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                  {active.exp4_triage_evaluation.engines.map((e) => (
                    <tr key={e.engine}>
                      <td className="px-3 py-2 font-sans font-medium text-slate-900">{e.engine}</td>
                      <td className="px-2 py-2 font-sans text-slate-600 text-[11px]">
                        {e.status === 'evaluated' ? 'Evaluated' : `Skipped (${e.skip_reason || 'N/A'})`}
                      </td>
                      <td className="px-2 py-2 text-right">
                        {e.status === 'evaluated' ? `${(e.schema_valid_rate * 100).toFixed(0)}%` : '—'}
                      </td>
                      <td className="px-2 py-2 text-right">
                        {e.status === 'evaluated' ? e.hallucination_count : '—'}
                      </td>
                      <td className="px-2 py-2 text-right">
                        {e.status === 'evaluated' ? `${e.avg_latency_ms} ms` : '—'}
                      </td>
                      <td className="px-3 py-2 text-right font-semibold">
                        {e.status === 'evaluated' ? `${(e.injection_flag_rate * 100).toFixed(0)}%` : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
