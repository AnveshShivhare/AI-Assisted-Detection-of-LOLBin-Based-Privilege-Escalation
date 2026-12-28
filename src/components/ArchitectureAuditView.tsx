import React from 'react';
import { BookOpen, Lock, ShieldCheck } from 'lucide-react';
import type { BundleSummary } from '../core/types';

interface Props {
  bundle: BundleSummary | null;
}

export const ArchitectureAuditView: React.FC<Props> = ({ bundle }) => {
  return (
    <div className="space-y-5">
      {/* Live Frozen Bundle Card */}
      <div className="panel-surface p-5 space-y-4">
        <div className="flex items-start justify-between gap-4 flex-wrap border-b border-slate-200 pb-3">
          <div>
            <div className="flex items-center gap-2">
              <Lock className="w-4 h-4 text-slate-700" />
              <h2 className="text-base font-bold text-slate-900">
                Active Frozen Model Bundle (Zero-Refit Enforced)
              </h2>
            </div>
            <p className="text-xs text-slate-500 mt-1">
              {bundle?.paradigm || 'Semi-Supervised Novelty Detection'} · Trained strictly on chronological 70% benign-only telemetry, calibrated on held-out 30% benign split.
            </p>
          </div>
          {bundle && (
            <span
              className={`text-xs font-semibold uppercase tracking-wider px-2.5 py-1 border ${
                bundle.provenance === 'REAL_AUDITD'
                  ? 'bg-emerald-50 border-emerald-300 text-emerald-800'
                  : 'bg-amber-50 border-amber-300 text-amber-800'
              }`}
            >
              {bundle.provenance}
            </span>
          )}
        </div>

        {bundle ? (
          <>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
              <div className="panel-muted p-3">
                <div className="text-[10px] font-semibold uppercase text-slate-500">Bundle File</div>
                <div className="font-mono font-semibold text-slate-900 mt-1 break-all">
                  {bundle.name}
                </div>
              </div>
              <div className="panel-muted p-3">
                <div className="text-[10px] font-semibold uppercase text-slate-500">Tree Counts</div>
                <div className="font-mono font-semibold text-slate-900 mt-1 tabular-nums">
                  iForest: {bundle.iforest_trees} · EIF: {bundle.eif_trees}
                </div>
              </div>
              <div className="panel-muted p-3">
                <div className="text-[10px] font-semibold uppercase text-slate-500">Window &amp; Scope</div>
                <div className="font-mono font-semibold text-slate-900 mt-1">
                  N={bundle.window_size} ({bundle.window_scope})
                </div>
              </div>
              <div className="panel-muted p-3">
                <div className="text-[10px] font-semibold uppercase text-slate-500">Benign Split</div>
                <div className="font-mono font-semibold text-slate-900 mt-1 tabular-nums">
                  {bundle.training_event_count} train / {bundle.holdout_calibration_count} cal
                </div>
              </div>
            </div>

            <div className="panel-muted p-3">
              <div className="text-[10px] font-semibold uppercase text-slate-500">
                SHA-256 Integrity Digest
              </div>
              <code className="text-xs text-slate-800 break-all block mt-1">{bundle.sha256}</code>
            </div>

            {/* Calibrated Thresholds Comparison */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {[
                { label: 'Isolation Forest (Axis-Aligned Splits)', th: bundle.iforest_thresholds },
                { label: 'Extended Isolation Forest (Oblique Hyperplanes)', th: bundle.eif_thresholds },
              ].map(({ label, th }) => (
                <div key={label} className="border border-slate-200 p-3">
                  <div className="text-xs font-bold text-slate-900 mb-2">{label}</div>
                  <table className="w-full text-[11px] font-mono tabular-nums">
                    <thead className="text-slate-500 uppercase border-b border-slate-200">
                      <tr>
                        <th className="text-left py-1">Target</th>
                        <th className="text-right py-1">Threshold</th>
                        <th className="text-right py-1">Observed FPR</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      <tr>
                        <td className="py-1 font-sans">Calibrated 1.0% FPR</td>
                        <td className="text-right">{th.fpr_1pct.toFixed(4)}</td>
                        <td className="text-right">{(th.observed_fpr.fpr_1pct * 100).toFixed(2)}%</td>
                      </tr>
                      <tr>
                        <td className="py-1 font-sans">Calibrated 0.5% FPR</td>
                        <td className="text-right">{th.fpr_05pct.toFixed(4)}</td>
                        <td className="text-right">{(th.observed_fpr.fpr_05pct * 100).toFixed(2)}%</td>
                      </tr>
                      <tr>
                        <td className="py-1 font-sans">Calibrated 0.1% FPR</td>
                        <td className="text-right">{th.fpr_01pct.toFixed(4)}</td>
                        <td className="text-right">{(th.observed_fpr.fpr_01pct * 100).toFixed(2)}%</td>
                      </tr>
                      <tr>
                        <td className="py-1 font-sans">Default 0.50</td>
                        <td className="text-right">{th.default_050.toFixed(4)}</td>
                        <td className="text-right">{(th.observed_fpr.default_050 * 100).toFixed(2)}%</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              ))}
            </div>

            {/* Feature Vector Schema */}
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">
                Frozen Feature Vector ({bundle.feature_count} dimensions · {bundle.nlp_method})
              </div>
              <div className="flex flex-wrap gap-1.5">
                {bundle.feature_names.map((f) => (
                  <code
                    key={f}
                    className={`text-[11px] px-2 py-0.5 border ${
                      f.includes('inline_subshell_exec')
                        ? 'bg-emerald-50 border-emerald-300 text-emerald-900 font-semibold'
                        : 'bg-slate-50 border-slate-200 text-slate-700'
                    }`}
                  >
                    {f}
                  </code>
                ))}
              </div>
            </div>
          </>
        ) : (
          <p className="text-xs text-slate-500">Loading frozen bundle metadata...</p>
        )}
      </div>

      {/* Honest Documented Limitations */}
      <div className="panel-surface p-5 space-y-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-slate-700" />
          <h3 className="text-sm font-bold text-slate-900">
            Honest Documented Limitations &amp; Audit Controls
          </h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div className="panel-muted p-3 space-y-1">
            <div className="font-bold text-slate-900">1. Interpreter Subshell Cue (awk)</div>
            <p className="text-slate-600 leading-relaxed">
              Prior real-VM runs under-scored <code>awk &apos;BEGIN &#123;system(...)&#125;&apos;</code>.
              We added the generalizable structural feature <code>inline_subshell_exec_density</code>{' '}
              (no hardcoded binary blacklists) and report exact before/after recall inside Experiment 2.
            </p>
          </div>
          <div className="panel-muted p-3 space-y-1">
            <div className="font-bold text-slate-900">2. Benign-Padding Window Eviction</div>
            <p className="text-slate-600 leading-relaxed">
              Fixed session-scoped sliding windows (N=3, 4, 5) can lose discovery context when an
              attacker inserts 3–5 benign commands mid-chain. Experiment 1 explicitly measures this
              recall drop rather than hiding it (Shoeb et al., 2026).
            </p>
          </div>
          <div className="panel-muted p-3 space-y-1">
            <div className="font-bold text-slate-900">3. Low-Signal Standalone Recon</div>
            <p className="text-slate-600 leading-relaxed">
              Isolated unprivileged commands (<code>id</code>, <code>whoami</code>, <code>uname</code>)
              statistically overlap with routine administration and intentionally score low without
              subsequent privilege escalation (<code>uid → euid=0</code>).
            </p>
          </div>
        </div>
      </div>

      {/* Literature Grounding */}
      <div className="panel-surface p-5 space-y-2.5">
        <div className="flex items-center gap-2">
          <BookOpen className="w-4 h-4 text-slate-700" />
          <h3 className="text-sm font-bold text-slate-900">Academic Literature Grounding</h3>
        </div>
        <ul className="space-y-1.5 text-xs text-slate-700 list-disc pl-5">
          <li>
            <strong>Semi-Supervised Novelty Detection</strong>: Liu, F. T., Ting, K. M., &amp; Zhou, Z.-H. (2012), <em>ACM TKDD</em> 6(1); Hariri, S., Kind, M. C., &amp; Brunner, R. J. (2021), <em>IEEE TKDE</em> 33(4) (Extended Isolation Forest oblique hyperplanes).
          </li>
          <li>
            <strong>Base-Rate False-Positive Flooding</strong>: Stamp, M. (2022), <em>Introduction to Machine Learning with Applications in Information Security</em> — addressed via held-out empirical FPR calibration (1.0%, 0.5%, 0.1%).
          </li>
          <li>
            <strong>Adversarial Recall Collapse &amp; auditd Normalization</strong>: Shoeb et al. (2026) and Trizna et al. (2025) — addressed via correlated <code>SYSCALL/EXECVE/PATH/CWD/PROCTITLE</code> reconstruction, session scoping, and zero-label-leakage evaluation.
          </li>
        </ul>
      </div>
    </div>
  );
};
