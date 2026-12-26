import React from 'react';
import {
  ArrowDown,
  BookOpen,
  Cpu,
  Database,
  Layers,
  Lock,
  ShieldAlert,
  Sparkles,
  Terminal,
} from 'lucide-react';
import type { PipelineModelInfo } from '../lib/pipeline/types';

interface SystemArchitectureViewProps {
  modelInfo: PipelineModelInfo;
}

const PIPELINE_STAGES = [
  {
    index: '01',
    title: 'Isolated Ubuntu Lab Capture Kit',
    module: 'simulators/linux/capture_lab_kit.sh',
    icon: Terminal,
    points: [
      'Standardized auditd rules for execve, privilege transitions, permission mods, and sudoers watches.',
      'Chronological 70/30 benign admin split plus 10 GTFOBins techniques across Tiers 1–3 and recon stress test.',
      'Emits clean unlabeled .log files alongside a separate evaluation_manifest.json.',
    ],
  },
  {
    index: '02',
    title: 'Telemetry Normalization Layer',
    module: 'src/lib/pipeline/telemetry.ts',
    icon: Database,
    points: [
      'Correlates SYSCALL, EXECVE, PATH, CWD, and PROCTITLE records by shared audit message ID.',
      'Decodes hex-encoded EXECVE argv payloads and reconstructs full command lines.',
      'Resolves parent process lineage from observed PID → comm mappings.',
    ],
  },
  {
    index: '03',
    title: 'Feature Extraction & Sliding Window Engine',
    module: 'src/lib/pipeline/featureExtractor.ts',
    icon: Layers,
    points: [
      'Computes Shannon entropy, lineage rarity, ancestral PID depth, and inline subshell-exec density.',
      'Builds deterministic TF-IDF + 5D TruncatedSVD embeddings via deflated power iteration.',
      'Aggregates 3-command sliding window deltas (entropy jump, token acceleration, UID/EUID shifts).',
    ],
  },
  {
    index: '04',
    title: 'Frozen Unsupervised Isolation Forest',
    module: 'src/lib/pipeline/isolationForest.ts · bundle.ts',
    icon: Lock,
    points: [
      '150-tree Isolation Forest with StandardScaler and per-OS Linux threshold calibration.',
      'SHA-256 verified JSON model bundle enforcing strict zero-refit inference (fit() throws once frozen).',
      'Supervised Decision Tree & Random Forest + SMOTE kept strictly in the evaluation contrast suite.',
    ],
  },
  {
    index: '05',
    title: 'Sanitized Zero-Shot SOC Attribution',
    module: 'src/lib/pipeline/explainer.ts',
    icon: Cpu,
    points: [
      'Explicitly strips label, tier, technique, mitre_technique_id, and source_provenance prior to analysis.',
      'Outputs plain-English verdicts, MITRE ATT&CK mappings, and offline deterministic rule fallback.',
    ],
  },
];

const HONEST_LIMITATIONS = [
  {
    title: 'Low-Signal Reconnaissance Chains',
    detail:
      'Pure discovery chains (whoami, id, hostname, uname, groups, ls, pwd) with no privilege transitions or suspicious tokens remain difficult for unsupervised Isolation Forest to separate from benign admin commands without inflating FPR—consistent with SLR (2026).',
  },
  {
    title: 'Inline Interpreter Commands (e.g., awk BEGIN {system(...)})',
    detail:
      'Short inline interpreter abuse previously stayed under 0.50 in real Ubuntu VM captures. This implementation adds a generalizable inline_subshell_exec_density structural feature (no hardcoded binary+flag overrides), which must be re-verified honestly on fresh Ubuntu VM logs.',
  },
  {
    title: 'Batch / Linux-Only Scope',
    detail:
      'Live kernel-hook EDR streaming and new Windows/Sysmon expansion are explicitly out of scope for this end-semester deliverable. Legacy synthetic datasets remain permanently labeled SYNTHETIC for regression testing and reference only.',
  },
];

const LITERATURE_CITATIONS = [
  {
    citation: 'Ongun et al. (RAID 2021) [LOLAL]:',
    summary: 'Command-line token embeddings for Living-off-the-Land detection.',
  },
  {
    citation: 'Stamp (2022):',
    summary: 'Scarcity of labeled malicious LOLBin traces motivating unsupervised baselines.',
  },
  {
    citation: 'Springer (2026):',
    summary: 'Temporal command windows outperform isolated single-command scoring.',
  },
  {
    citation: 'Barr-Smith et al. (IEEE S&P 2021) [Survivalism]:',
    summary: 'Empirical dual-use binary prevalence justifying target GTFOBin selection.',
  },
  {
    citation: 'Liu, Ting, Zhou (IEEE ICDM 2008):',
    summary: 'Isolation Forest unsupervised random-partitioning anomaly detection.',
  },
  {
    citation: 'Systematic Literature Review (2026):',
    summary: 'Expected Isolation Forest degradation on stealthy and low-signal intrusions.',
  },
  {
    citation: 'Ali & Kostakos (2023) [HuntGPT] & Houssel et al. (2024):',
    summary: 'Pairing ML anomaly detection with grounded, hallucination-resistant SOC explanations.',
  },
];

export const SystemArchitectureView: React.FC<SystemArchitectureViewProps> = ({ modelInfo }) => {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="flex items-center gap-2 text-xl font-semibold tracking-tight text-slate-50">
          <Sparkles className="h-5 w-5 text-teal-400" />
          System Architecture &amp; Methodological Audit
        </h2>
        <p className="mt-1 text-sm leading-relaxed text-slate-400">
          Synchronized Linux-only batch CLI and Kestrel EDR web console backed by a single frozen,
          SHA-256 verified TypeScript detection engine.
        </p>
      </div>

      {/* Live Active Bundle Topology */}
      <section className="kestrel-surface grid grid-cols-2 gap-4 rounded-2xl p-5 text-xs sm:grid-cols-4">
        <div>
          <p className="text-slate-400">Bundle Provenance</p>
          <p
            className={`mt-1 font-mono text-sm font-semibold ${
              modelInfo.provenance === 'REAL_AUDITD' ? 'text-emerald-400' : 'text-amber-300'
            }`}
          >
            {modelInfo.provenance}
          </p>
        </div>
        <div>
          <p className="text-slate-400">NLP Embedding</p>
          <p className="mt-1 font-mono text-sm font-semibold text-slate-100">
            {modelInfo.nlp_method === 'truncated_svd_power_iter'
              ? 'TruncatedSVD (5D)'
              : modelInfo.nlp_method}
          </p>
        </div>
        <div>
          <p className="text-slate-400">Model Topology</p>
          <p className="mt-1 font-mono text-sm font-semibold tabular-nums text-slate-100">
            {modelInfo.n_estimators} trees · {modelInfo.feature_count} feat · N={modelInfo.window_size}
          </p>
        </div>
        <div>
          <p className="text-slate-400">Zero-Refit Guard</p>
          <p className="mt-1 font-mono text-sm font-semibold text-teal-300">
            {modelInfo.zero_refit_enforced ? 'Frozen & Enforced' : 'Unlocked'}
          </p>
        </div>
      </section>

      {/* Visual Connected Pipeline Flow */}
      <section className="kestrel-surface rounded-2xl p-5 sm:p-6">
        <h3 className="mb-5 text-sm font-semibold text-slate-100">
          End-to-End Detection Pipeline
        </h3>
        <div className="space-y-2">
          {PIPELINE_STAGES.map((stage, idx) => {
            const Icon = stage.icon;
            return (
              <React.Fragment key={stage.index}>
                <div className="kestrel-inset flex flex-col gap-3 rounded-xl p-4 sm:flex-row sm:items-start sm:gap-4">
                  <div className="flex items-center gap-3 sm:w-64 sm:shrink-0">
                    <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-teal-400/12 text-teal-300 ring-1 ring-teal-400/30">
                      <Icon className="h-4 w-4" />
                    </span>
                    <div className="min-w-0">
                      <p className="text-xs font-semibold text-slate-100">
                        {stage.index}. {stage.title}
                      </p>
                      <p className="truncate font-mono text-[10px] text-slate-400">
                        {stage.module}
                      </p>
                    </div>
                  </div>
                  <ul className="flex-1 space-y-1 text-xs leading-relaxed text-slate-300 sm:border-l sm:border-white/[0.06] sm:pl-4">
                    {stage.points.map((pt) => (
                      <li key={pt}>{pt}</li>
                    ))}
                  </ul>
                </div>
                {idx < PIPELINE_STAGES.length - 1 && (
                  <div className="flex justify-center py-0.5">
                    <ArrowDown className="h-4 w-4 text-teal-400/60" />
                  </div>
                )}
              </React.Fragment>
            );
          })}
        </div>
      </section>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="kestrel-surface rounded-2xl p-5 sm:p-6">
          <h3 className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-100">
            <ShieldAlert className="h-4 w-4 text-amber-400" />
            Known Limitations &amp; Scope Boundaries
          </h3>
          <div className="space-y-4 text-sm">
            {HONEST_LIMITATIONS.map((item) => (
              <div key={item.title} className="border-b border-white/[0.05] pb-3 last:border-b-0 last:pb-0">
                <p className="text-xs font-semibold text-slate-100">{item.title}</p>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">{item.detail}</p>
              </div>
            ))}
          </div>
        </section>

        <section className="kestrel-surface rounded-2xl p-5 sm:p-6">
          <h3 className="mb-4 flex items-center gap-2 text-sm font-semibold text-slate-100">
            <BookOpen className="h-4 w-4 text-teal-400" />
            Grounding Literature Citations
          </h3>
          <ol className="list-decimal space-y-2.5 pl-5 text-xs leading-relaxed text-slate-400">
            {LITERATURE_CITATIONS.map((item) => (
              <li key={item.citation}>
                <strong className="text-slate-200">{item.citation}</strong> {item.summary}
              </li>
            ))}
          </ol>
        </section>
      </div>
    </div>
  );
};
