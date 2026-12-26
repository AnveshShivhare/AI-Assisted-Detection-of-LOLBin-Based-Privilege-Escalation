import React, { useState } from 'react';
import {
  Activity,
  ChevronDown,
  ChevronRight,
  Loader2,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { ScoredEvent, SOCExplanation } from '../lib/pipeline/types';

interface AnomalyDossierCardProps {
  event: ScoredEvent;
  explanation: SOCExplanation | null;
  explaining: boolean;
}

const ScoreRadialGauge: React.FC<{ score: number; flagged: boolean }> = ({
  score,
  flagged,
}) => {
  const clamped = Math.max(0, Math.min(1, score));
  const r = 30;
  const circ = 2 * Math.PI * r;
  const dashOffset = circ * (1 - clamped);
  const stroke = flagged ? '#fb7185' : score >= 0.2 ? '#fbbf24' : '#34d399';

  return (
    <div className="relative h-[78px] w-[78px] shrink-0">
      <svg viewBox="0 0 76 76" className="h-full w-full -rotate-90">
        <circle
          cx="38"
          cy="38"
          r={r}
          fill="none"
          stroke="rgba(148,163,184,0.16)"
          strokeWidth="6"
        />
        <circle
          cx="38"
          cy="38"
          r={r}
          fill="none"
          stroke={stroke}
          strokeWidth="6"
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={dashOffset}
          className="transition-all duration-300"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-mono text-sm font-bold tabular-nums text-slate-50">
          {score.toFixed(2)}
        </span>
        <span className="text-[9px] font-medium text-slate-400">score</span>
      </div>
    </div>
  );
};

export const AnomalyDossierCard: React.FC<AnomalyDossierCardProps> = ({
  event,
  explanation,
  explaining,
}) => {
  const [rawAuditOpen, setRawAuditOpen] = useState(false);

  const verdict = explanation?.verdict || 'Suspicious';
  const isMalicious = verdict.includes('Malicious');
  const isSuspicious = verdict.includes('Suspicious');
  const confidence = explanation?.confidence_score ?? 0.85;

  const deviations = event._top_deviations || [];
  const maxAbsZ = Math.max(3, ...deviations.map((d) => Math.abs(d.z_score)));

  return (
    <section
      aria-label="Behavioral Deviations and AI SOC Attribution"
      className="kestrel-surface grid grid-cols-1 gap-6 rounded-2xl p-5 sm:p-6 lg:grid-cols-2 lg:gap-8"
    >
      {/* LEFT: Behavioral Deviations & Lineage */}
      <div className="space-y-5">
        <div className="flex items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-base font-semibold tracking-tight text-slate-50">
            <Activity className="h-4 w-4 text-teal-400" />
            Behavioral Deviations &amp; Lineage
          </h3>
          <span
            className={`text-xs font-semibold ${
              event._flagged ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            {event._flagged ? 'Anomaly Flagged' : 'Within Baseline'}
          </span>
        </div>

        <div className="flex items-center gap-4 border-y border-white/[0.06] py-4">
          <ScoreRadialGauge score={event._computed_score} flagged={event._flagged} />
          <div className="min-w-0 flex-1 space-y-1 text-xs">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
              <span className="font-mono font-semibold text-slate-100">
                {event.process_name}
              </span>
              <span className="font-mono text-slate-500">PID {event.process_id}</span>
              <span aria-hidden="true" className="text-slate-600">←</span>
              <span className="font-mono text-slate-300">{event.parent_process_name}</span>
              <span className="font-mono text-slate-500">PPID {event.parent_process_id}</span>
            </div>
            <div className="flex flex-wrap items-center gap-x-2 text-slate-400">
              <span>User</span>
              <code className="font-mono text-slate-200">{event.user}</code>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="font-mono tabular-nums text-slate-300">
                UID {event.uid} / EUID {event.euid}
              </span>
              {String(event.euid) === '0' && (
                <>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className="font-medium text-rose-400">Root effective privilege</span>
                </>
              )}
            </div>
            <div className="font-mono text-[11px] text-slate-500">
              Exact score: {event._computed_score.toFixed(4)}
            </div>
          </div>
        </div>

        <div>
          <p className="mb-1.5 text-xs font-medium text-slate-400">Executed command</p>
          <pre className="overflow-x-auto rounded-lg border border-white/[0.06] bg-[#070B12] px-3.5 py-2.5 font-mono text-xs leading-relaxed text-slate-100">
            <span className="mr-1.5 select-none text-teal-400">$</span>
            {event.command_line || 'unknown'}
          </pre>
        </div>

        <div>
          <div className="mb-2.5 flex items-center justify-between gap-2 text-xs">
            <span className="font-medium text-slate-300">
              Top feature deviations from benign baseline (Z-score)
            </span>
            <span className="font-mono text-[10px] text-slate-500">0σ baseline</span>
          </div>

          {deviations.length > 0 ? (
            <div className="space-y-3">
              {deviations.map((dev) => {
                const absZ = Math.abs(dev.z_score);
                const pct = Math.min(50, Math.max(2, (absZ / maxAbsZ) * 50));
                const isPos = dev.z_score >= 0;
                const isHigh = absZ >= 2.0;

                return (
                  <div key={dev.feature} className="space-y-1.5">
                    <div className="flex items-baseline justify-between gap-2 text-xs">
                      <span className="truncate font-mono text-slate-200" title={dev.feature}>
                        {dev.feature}
                      </span>
                      <div className="flex shrink-0 items-baseline gap-2.5 font-mono text-[11px] tabular-nums">
                        <span className="text-slate-500">
                          {dev.observed_value.toFixed(2)} vs {dev.baseline_mean.toFixed(2)}
                        </span>
                        <span
                          className={`w-14 text-right font-semibold ${
                            isHigh ? 'text-rose-400' : 'text-teal-300'
                          }`}
                        >
                          {dev.z_score >= 0 ? `+${dev.z_score.toFixed(2)}σ` : `${dev.z_score.toFixed(2)}σ`}
                        </span>
                      </div>
                    </div>

                    <div className="relative h-2 w-full rounded-full bg-white/[0.07]">
                      <span
                        className="absolute top-0 bottom-0 left-1/2 w-px bg-slate-500/60"
                        aria-hidden="true"
                      />
                      <div
                        className={`absolute top-0 bottom-0 rounded-full transition-all duration-300 ${
                          isHigh
                            ? 'bg-rose-500'
                            : isPos
                              ? 'bg-teal-400'
                              : 'bg-slate-400'
                        }`}
                        style={
                          isPos
                            ? { left: '50%', width: `${pct}%` }
                            : { left: `${50 - pct}%`, width: `${pct}%` }
                        }
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <p className="text-xs text-slate-400">
              All feature values conform closely to the benign baseline distribution.
            </p>
          )}
        </div>
      </div>

      {/* RIGHT: SOC Analyst Attribution */}
      <div className="space-y-5 border-t border-white/[0.06] pt-5 lg:border-t-0 lg:border-l lg:pt-0 lg:pl-8">
        <div className="flex items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-base font-semibold tracking-tight text-slate-50">
            <Shield className="h-4 w-4 text-teal-400" />
            SOC Analyst Attribution
          </h3>
          {explaining && (
            <span className="inline-flex items-center gap-1.5 text-xs text-slate-400">
              <Loader2 className="h-3.5 w-3.5 animate-spin text-teal-400" />
              Analyzing
            </span>
          )}
        </div>

        <div
          className={`flex items-center gap-2.5 rounded-xl border px-4 py-3 text-sm font-semibold ${
            isMalicious
              ? 'border-rose-500/30 bg-rose-500/10 text-rose-200'
              : isSuspicious
                ? 'border-amber-400/30 bg-amber-500/10 text-amber-200'
                : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
          }`}
        >
          {isMalicious ? (
            <ShieldAlert className="h-4.5 w-4.5 shrink-0 text-rose-400" />
          ) : (
            <ShieldCheck
              className={`h-4.5 w-4.5 shrink-0 ${
                isSuspicious ? 'text-amber-400' : 'text-emerald-400'
              }`}
            />
          )}
          <span>{verdict}</span>
        </div>

        <div className="grid grid-cols-1 gap-4 border-b border-white/[0.06] pb-4 sm:grid-cols-2">
          <div>
            <p className="text-[11px] font-medium text-slate-400">Attributed technique</p>
            <p className="mt-1 text-sm font-semibold text-slate-100">
              {explanation?.attributed_technique || 'Living-off-the-Land Technique'}
            </p>
          </div>
          <div>
            <p className="text-[11px] font-medium text-slate-400">MITRE ATT&amp;CK mapping</p>
            <p className="mt-1 font-mono text-sm font-semibold text-teal-300">
              {explanation?.mitre_id || 'T1059'}
            </p>
          </div>
        </div>

        <div>
          <div className="mb-1.5 flex items-center justify-between text-xs">
            <span className="font-medium text-slate-300">Attribution confidence</span>
            <span className="font-mono font-semibold tabular-nums text-slate-100">
              {Math.round(confidence * 100)}%
            </span>
          </div>
          <div className="h-2 w-full overflow-hidden rounded-full bg-white/[0.08]">
            <div
              className={`h-full rounded-full transition-all duration-300 ${
                isMalicious
                  ? 'bg-rose-500'
                  : isSuspicious
                    ? 'bg-amber-400'
                    : 'bg-emerald-400'
              }`}
              style={{ width: `${Math.min(100, Math.max(0, Math.round(confidence * 100)))}%` }}
            />
          </div>
        </div>

        <div>
          <p className="mb-1.5 text-xs font-medium text-slate-400">
            Plain-English assessment
          </p>
          <p className="text-sm leading-relaxed text-slate-300">
            {explanation?.plain_english_explanation || 'No justification available.'}
          </p>
        </div>

        <div className="border-t border-white/[0.06] pt-3">
          <button
            type="button"
            aria-expanded={rawAuditOpen}
            onClick={() => setRawAuditOpen((p) => !p)}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 transition hover:text-slate-100"
          >
            {rawAuditOpen ? (
              <ChevronDown className="h-3.5 w-3.5" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5" />
            )}
            <span>Raw auditd / telemetry record</span>
          </button>
          {rawAuditOpen && (
            <pre className="mt-2.5 max-h-48 overflow-auto rounded-lg border border-white/[0.06] bg-[#070B12] p-3 font-mono text-[11px] leading-relaxed text-slate-200">
              {event.raw_event || 'No raw syslog / audit lines captured.'}
            </pre>
          )}
        </div>
      </div>
    </section>
  );
};
