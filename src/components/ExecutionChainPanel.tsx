import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowDown,
  ArrowRight,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  GitBranch,
  Play,
  ShieldAlert,
  Square,
  Zap,
} from 'lucide-react';
import { extractExecutionChain } from '../lib/pipeline/executionChain';
import type { ExecutionChainItem, ScoredEvent } from '../lib/pipeline/types';

type SequenceViewMode = 'window3' | 'context5' | 'session';

interface ExecutionChainPanelProps {
  scoredEvents: ScoredEvent[];
  selectedEventIdx: number;
  highestAnomalyIdx: number;
  decisionThreshold: number;
  windowSize?: number;
  onInspectEvent: (idx: number) => void;
}

function formatShortTime(ts: string): string {
  if (!ts) return '—';
  if (ts.includes('T')) return ts.split('T')[1].replace('+00:00', 'Z').slice(0, 8);
  return ts.slice(0, 8);
}

function computeElapsedLabel(prevTs: string, currTs: string): string | null {
  const a = Date.parse(prevTs || '');
  const b = Date.parse(currTs || '');
  if (Number.isNaN(a) || Number.isNaN(b)) return null;
  const diffSec = Math.max(0, (b - a) / 1000);
  if (diffSec < 1) return `${Math.round(diffSec * 1000)}ms`;
  if (diffSec < 60) return `+${diffSec.toFixed(diffSec < 10 ? 1 : 0)}s`;
  const mins = Math.floor(diffSec / 60);
  const secs = Math.round(diffSec % 60);
  return `+${mins}m ${secs}s`;
}

function extractTrailingWindow(
  scoredEvents: ScoredEvent[],
  targetIdx: number,
  windowSize: number
): ExecutionChainItem[] {
  if (!scoredEvents.length || targetIdx < 0 || targetIdx >= scoredEvents.length) return [];
  const start = Math.max(0, targetIdx - (windowSize - 1));
  const items: ExecutionChainItem[] = [];
  for (let idx = start; idx <= targetIdx; idx++) {
    items.push({
      index: idx,
      rel_pos: idx - targetIdx,
      is_target: idx === targetIdx,
      event: scoredEvents[idx],
      session_step: idx - start + 1,
      session_total: targetIdx - start + 1,
    });
  }
  return items;
}

const SequenceTrajectorySvg: React.FC<{
  items: ExecutionChainItem[];
  decisionThreshold: number;
  replayStep: number | null;
  onInspectEvent: (idx: number) => void;
}> = ({ items, decisionThreshold, replayStep, onInspectEvent }) => {
  if (items.length === 0) return null;

  const W = 900;
  const H = 132;
  const PAD_X = 76;
  const PAD_T = 28;
  const PAD_B = 26;
  const plotW = W - PAD_X * 2;
  const plotH = H - PAD_T - PAD_B;

  const xAt = (i: number) =>
    items.length === 1 ? W / 2 : PAD_X + (i / (items.length - 1)) * plotW;
  const yAt = (score: number) => PAD_T + (1 - Math.max(0, Math.min(1, score))) * plotH;

  const threshY = yAt(decisionThreshold);
  const pts = items.map((it, i) => ({
    x: xAt(i),
    y: yAt(it.event._computed_score),
    score: it.event._computed_score,
    flagged: it.event._computed_score >= decisionThreshold,
    item: it,
    stepIdx: i,
  }));

  const linePath = pts
    .map((p, i) => {
      if (i === 0) return `M ${p.x} ${p.y}`;
      const prev = pts[i - 1];
      const cx = (prev.x + p.x) / 2;
      return `C ${cx} ${prev.y}, ${cx} ${p.y}, ${p.x} ${p.y}`;
    })
    .join(' ');

  const areaPath =
    pts.length > 1
      ? `${linePath} L ${pts[pts.length - 1].x} ${PAD_T + plotH} L ${pts[0].x} ${PAD_T + plotH} Z`
      : '';

  return (
    <div className="w-full overflow-x-auto">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="h-[128px] w-full min-w-[460px]"
        role="img"
        aria-label="Anomaly score trajectory across the command sequence"
      >
        <defs>
          <linearGradient id="kestrelSeqStroke" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#2dd4bf" />
            <stop offset="55%" stopColor="#fbbf24" />
            <stop offset="100%" stopColor="#fb7185" />
          </linearGradient>
          <linearGradient id="kestrelSeqArea" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#2dd4bf" stopOpacity="0.22" />
            <stop offset="100%" stopColor="#2dd4bf" stopOpacity="0.01" />
          </linearGradient>
        </defs>

        {/* Danger zone above threshold */}
        <rect
          x={24}
          y={PAD_T}
          width={W - 48}
          height={Math.max(0, threshY - PAD_T)}
          fill="#f43f5e"
          fillOpacity={0.09}
          rx={4}
        />

        {/* Baseline & threshold lines */}
        <line
          x1={24}
          y1={PAD_T + plotH}
          x2={W - 24}
          y2={PAD_T + plotH}
          stroke="rgba(148,163,184,0.2)"
          strokeWidth={1}
        />
        <line
          x1={24}
          y1={threshY}
          x2={W - 24}
          y2={threshY}
          stroke="#fb7185"
          strokeWidth={1}
          strokeDasharray="4 4"
        />
        <text
          x={W - 28}
          y={Math.max(13, threshY - 6)}
          textAnchor="end"
          className="fill-rose-400 font-mono text-[10px] font-medium"
        >
          threshold {decisionThreshold.toFixed(2)}
        </text>

        {/* Area & Smooth Curve */}
        {areaPath && <path d={areaPath} fill="url(#kestrelSeqArea)" />}
        {linePath && (
          <path
            d={linePath}
            fill="none"
            stroke="url(#kestrelSeqStroke)"
            strokeWidth={2.5}
            strokeLinecap="round"
          />
        )}

        {/* Segment deltas */}
        {pts.slice(1).map((p, idx) => {
          const prev = pts[idx];
          const delta = p.score - prev.score;
          if (Math.abs(delta) < 0.02) return null;
          const midX = (prev.x + p.x) / 2;
          const midY = Math.min(prev.y, p.y) - 10;
          const colorClass =
            delta >= 0.15 ? 'fill-rose-400' : delta > 0 ? 'fill-amber-300' : 'fill-emerald-400';
          return (
            <text
              key={`delta-${p.item.index}`}
              x={midX}
              y={Math.max(14, midY)}
              textAnchor="middle"
              className={`font-mono text-[10px] font-semibold ${colorClass}`}
            >
              {delta >= 0 ? `+${delta.toFixed(2)}` : delta.toFixed(2)}
            </text>
          );
        })}

        {/* Nodes */}
        {pts.map((p) => {
          const isHighlighted = replayStep === null || replayStep === p.stepIdx;
          const strokeColor = p.flagged ? '#fb7185' : p.score >= 0.2 ? '#fbbf24' : '#34d399';
          const label = p.item.is_target
            ? 'Target'
            : p.item.rel_pos < 0
              ? `t${p.item.rel_pos}`
              : `t+${p.item.rel_pos}`;
          return (
            <g
              key={p.item.index}
              className="cursor-pointer transition-opacity duration-200"
              style={{ opacity: isHighlighted ? 1 : 0.3 }}
              onClick={() => onInspectEvent(p.item.index)}
            >
              <line
                x1={p.x}
                y1={p.y}
                x2={p.x}
                y2={PAD_T + plotH}
                stroke={p.item.is_target ? 'rgba(248,250,252,0.45)' : 'rgba(148,163,184,0.2)'}
                strokeWidth={p.item.is_target ? 1.25 : 1}
                strokeDasharray={p.item.is_target ? undefined : '2 2'}
              />
              <circle
                cx={p.x}
                cy={p.y}
                r={p.item.is_target ? 7.5 : 5.5}
                fill={p.item.is_target ? strokeColor : '#0b111d'}
                stroke={strokeColor}
                strokeWidth={2.5}
              />
              <text
                x={p.x}
                y={Math.max(14, p.y - 12)}
                textAnchor="middle"
                className="fill-slate-100 font-mono text-[11px] font-bold"
              >
                {p.score.toFixed(3)}
              </text>
              <text
                x={p.x}
                y={H - 6}
                textAnchor="middle"
                className={`font-mono text-[10px] ${
                  p.item.is_target ? 'fill-slate-100 font-semibold' : 'fill-slate-400'
                }`}
              >
                {label} · {p.item.event.process_name}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
};

export const ExecutionChainPanel: React.FC<ExecutionChainPanelProps> = ({
  scoredEvents,
  selectedEventIdx,
  highestAnomalyIdx,
  decisionThreshold,
  windowSize = 3,
  onInspectEvent,
}) => {
  const [viewMode, setViewMode] = useState<SequenceViewMode>('window3');
  const [forensicsExpanded, setForensicsExpanded] = useState(false);
  const [replayStep, setReplayStep] = useState<number | null>(null);
  const timerRef = useRef<number | null>(null);

  const { items: chainItems, summary } = useMemo(() => {
    if (viewMode === 'window3') {
      const items = extractTrailingWindow(scoredEvents, selectedEventIdx, windowSize);
      const scores = items.map((it) => it.event._computed_score);
      const minSc = scores.length ? Math.min(...scores) : 0;
      const maxSc = scores.length ? Math.max(...scores) : 0;
      const targetEv = scoredEvents[selectedEventIdx];
      const uids = items.map((it) => String(it.event.uid ?? ''));
      const euids = items.map((it) => String(it.event.euid ?? ''));
      const hasPrivEsc =
        euids.some((e) => e === '0') && uids.some((u) => u !== '0' && u !== '' && u !== 'none');
      return {
        items,
        summary: {
          length: items.length,
          target_score: targetEv?._computed_score ?? 0,
          score_delta: (targetEv?._computed_score ?? 0) - minSc,
          min_score: minSc,
          max_score: maxSc,
          has_priv_escalation: hasPrivEsc,
          session_id: targetEv?.session_id || 'unknown',
          scores,
        },
      };
    }
    return extractExecutionChain(
      scoredEvents,
      selectedEventIdx,
      viewMode === 'session' ? 'session' : 'window',
      2
    );
  }, [scoredEvents, selectedEventIdx, viewMode, windowSize]);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearInterval(timerRef.current);
    };
  }, []);

  useEffect(() => {
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
    setReplayStep(null);
  }, [selectedEventIdx, viewMode]);

  const stopReplay = () => {
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
    setReplayStep(null);
  };

  const startReplay = () => {
    if (replayStep !== null) {
      stopReplay();
      return;
    }
    if (chainItems.length === 0) return;
    let current = 0;
    setReplayStep(0);
    timerRef.current = window.setInterval(() => {
      current += 1;
      if (current >= chainItems.length) {
        if (timerRef.current !== null) {
          window.clearInterval(timerRef.current);
          timerRef.current = null;
        }
        setReplayStep(null);
      } else {
        setReplayStep(current);
      }
    }, 750);
  };

  const isThreeCmdMode = viewMode === 'window3';
  const showContextNote = summary.score_delta >= 0.25 || summary.has_priv_escalation;

  return (
    <section
      aria-label="Visual 3-Command Sequence Window"
      className="kestrel-surface rounded-2xl p-5 sm:p-6"
    >
      {/* Header & Controls */}
      <div className="flex flex-col gap-4 border-b border-white/[0.07] pb-4 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold tracking-tight text-slate-50">
            <GitBranch className="h-4.5 w-4.5 text-teal-400" />
            {isThreeCmdMode ? `${windowSize}-Command Sequence Window` : 'Execution Chain Context'}
          </h2>
          <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-xs text-slate-400">
            <span>
              Event <strong className="font-mono text-slate-200">#{selectedEventIdx}</strong>
            </span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="max-w-[200px] truncate font-mono text-[11px]" title={summary.session_id}>
              {summary.session_id}
            </span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="font-mono tabular-nums">
              {summary.score_delta > 0.05 ? (
                <span className="font-medium text-rose-400">
                  +{summary.score_delta.toFixed(3)} score surge
                </span>
              ) : (
                'Steady baseline'
              )}
            </span>
            {summary.has_priv_escalation && (
              <>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span className="inline-flex items-center gap-1 font-medium text-rose-400">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Root Escalation (EUID 0)
                </span>
              </>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center rounded-lg border border-white/[0.1] bg-[#090E17]">
            <button
              type="button"
              disabled={selectedEventIdx <= 0}
              onClick={() => onInspectEvent(Math.max(0, selectedEventIdx - 1))}
              aria-label="Previous command"
              className="px-2 py-1.5 text-slate-300 transition hover:bg-white/[0.05] hover:text-white disabled:opacity-30"
            >
              <ChevronLeft className="h-4 w-4" />
            </button>
            <button
              type="button"
              disabled={selectedEventIdx >= scoredEvents.length - 1}
              onClick={() => onInspectEvent(Math.min(scoredEvents.length - 1, selectedEventIdx + 1))}
              aria-label="Next command"
              className="border-l border-white/[0.08] px-2 py-1.5 text-slate-300 transition hover:bg-white/[0.05] hover:text-white disabled:opacity-30"
            >
              <ChevronRight className="h-4 w-4" />
            </button>
          </div>

          <button
            type="button"
            onClick={startReplay}
            className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.12] bg-white/[0.04] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-teal-400/40 hover:bg-teal-400/10 hover:text-teal-200 whitespace-nowrap"
          >
            {replayStep !== null ? (
              <>
                <Square className="h-3 w-3 fill-current" />
                Stop Replay
              </>
            ) : (
              <>
                <Play className="h-3 w-3 fill-current" />
                Replay Sequence
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => onInspectEvent(highestAnomalyIdx)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-teal-400 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-teal-300 whitespace-nowrap"
          >
            <Zap className="h-3.5 w-3.5" />
            Highest Anomaly
          </button>
        </div>
      </div>

      {/* Mode Switcher + Event Picker */}
      <div className="mt-4 flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
        <div
          role="group"
          aria-label="Sequence Window View Mode"
          className="inline-flex w-fit flex-wrap items-center gap-1 rounded-xl bg-[#090E17] p-1 ring-1 ring-white/[0.07]"
        >
          {(
            [
              { id: 'window3', label: `${windowSize}-Cmd Model Window` },
              { id: 'context5', label: 'Context (t-2..t+2)' },
              { id: 'session', label: 'Same Session' },
            ] as const
          ).map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => setViewMode(opt.id)}
              aria-pressed={viewMode === opt.id}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition whitespace-nowrap ${
                viewMode === opt.id
                  ? 'bg-[#172235] text-teal-200 ring-1 ring-white/[0.08]'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>

        <div className="w-full md:max-w-md">
          <label htmlFor="dossier-event-select" className="sr-only">
            Select Process Execution Event
          </label>
          <select
            id="dossier-event-select"
            value={selectedEventIdx}
            onChange={(e) => onInspectEvent(parseInt(e.target.value, 10))}
            className="w-full rounded-lg border border-white/[0.1] bg-[#090E17] px-3 py-2 font-mono text-xs text-slate-200 focus:border-teal-400/50 focus:outline-none"
          >
            {scoredEvents.map((ev) => {
              const tag = ev._flagged ? 'ANOMALY' : 'NORMAL';
              const cmdPreview =
                ev.command_line.length > 48
                  ? `${ev.command_line.slice(0, 48)}...`
                  : ev.command_line;
              return (
                <option key={ev._index} value={ev._index} className="bg-[#0D131F] text-slate-100">
                  #{String(ev._index).padStart(3, '0')} · {tag} · {ev._computed_score.toFixed(3)} · {ev.process_name} · {cmdPreview}
                </option>
              );
            })}
          </select>
        </div>
      </div>

      {/* Trajectory Curve */}
      <div className="kestrel-inset mt-4 rounded-xl px-3 py-2">
        <SequenceTrajectorySvg
          items={chainItems}
          decisionThreshold={decisionThreshold}
          replayStep={replayStep}
          onInspectEvent={onInspectEvent}
        />
      </div>

      {/* Connected Command Step Flow */}
      <div
        className={
          isThreeCmdMode && chainItems.length === 3
            ? 'mt-5 grid grid-cols-1 items-stretch gap-3 xl:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)_auto_minmax(0,1fr)]'
            : 'mt-5 grid grid-cols-1 items-stretch gap-3 md:grid-cols-2 xl:grid-cols-5'
        }
      >
        {chainItems.map((it, idx) => {
          const ev = it.event;
          const sc = ev._computed_score;
          const isFlagged = sc >= decisionThreshold;
          const isCaution = !isFlagged && sc >= 0.2;
          const isRoot = String(ev.euid) === '0' || String(ev.uid) === '0';
          const scorePct = Math.min(100, Math.max(2, Math.round(sc * 100)));
          const thresholdPct = Math.min(100, Math.max(0, Math.round(decisionThreshold * 100)));

          const isReplayDimmed = replayStep !== null && idx > replayStep;
          const isReplayCurrent = replayStep !== null && idx === replayStep;

          const prevItem = idx > 0 ? chainItems[idx - 1] : null;
          const elapsed = prevItem ? computeElapsedLabel(prevItem.event.timestamp, ev.timestamp) : null;
          const scoreDelta = prevItem ? sc - prevItem.event._computed_score : 0;
          const privEscalated =
            prevItem !== null &&
            String(prevItem.event.euid) !== '0' &&
            String(ev.euid) === '0';
          const binaryChanged =
            prevItem !== null && prevItem.event.process_name !== ev.process_name;

          const stepTitle = isThreeCmdMode
            ? `Step ${idx + 1} of ${chainItems.length}`
            : it.is_target
              ? 'Target'
              : `Step t${it.rel_pos > 0 ? `+${it.rel_pos}` : it.rel_pos}`;
          const offsetTag = it.is_target
            ? 'Target'
            : `t${it.rel_pos > 0 ? `+${it.rel_pos}` : it.rel_pos}`;

          return (
            <React.Fragment key={it.index}>
              {isThreeCmdMode && chainItems.length === 3 && idx > 0 && (
                <div
                  className={`flex flex-row items-center justify-center gap-2 py-1 transition-opacity duration-200 xl:w-14 xl:flex-col xl:gap-1 ${
                    isReplayDimmed ? 'opacity-25' : 'opacity-100'
                  }`}
                >
                  <ArrowDown className="h-4 w-4 text-slate-500 xl:hidden" />
                  <div className="flex flex-wrap items-center justify-center gap-x-2 gap-y-0.5 text-center xl:flex-col xl:gap-1">
                    {elapsed && (
                      <span className="font-mono text-[10px] font-medium text-slate-400">
                        {elapsed}
                      </span>
                    )}
                    <ArrowRight className="hidden h-4 w-4 text-teal-400/70 xl:block" />
                    <span
                      className={`font-mono text-[10px] font-semibold tabular-nums ${
                        scoreDelta >= 0.15
                          ? 'text-rose-400'
                          : scoreDelta > 0.02
                            ? 'text-amber-300'
                            : scoreDelta < -0.05
                              ? 'text-emerald-400'
                              : 'text-slate-500'
                      }`}
                    >
                      {scoreDelta >= 0 ? `+${scoreDelta.toFixed(2)}` : scoreDelta.toFixed(2)}
                    </span>
                    {privEscalated ? (
                      <span className="text-[10px] font-semibold text-rose-400">
                        → EUID 0
                      </span>
                    ) : binaryChanged ? (
                      <span className="text-[10px] text-slate-500">
                        bin shift
                      </span>
                    ) : null}
                  </div>
                </div>
              )}

              <article
                onClick={() => {
                  if (!it.is_target) onInspectEvent(it.index);
                }}
                className={`group flex min-w-0 flex-col justify-between rounded-xl border p-4 transition-all duration-200 ${
                  isReplayCurrent ? 'seq-step-active border-teal-400 ring-2 ring-teal-400/35' : ''
                } ${
                  isReplayDimmed ? 'opacity-30' : 'opacity-100'
                } ${
                  it.is_target
                    ? isFlagged
                      ? 'border-rose-400/45 bg-rose-500/[0.06]'
                      : 'border-teal-400/45 bg-teal-400/[0.05]'
                    : 'cursor-pointer border-white/[0.09] bg-[#141C2B] hover:border-white/[0.2] hover:bg-[#182235]'
                }`}
              >
                <div className="space-y-3">
                  {/* Header */}
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-100">
                        <span
                          className={`inline-flex h-5 w-5 items-center justify-center rounded-full font-mono text-[10px] font-bold ${
                            it.is_target
                              ? isFlagged
                                ? 'bg-rose-500 text-white'
                                : 'bg-teal-400 text-slate-950'
                              : 'bg-slate-700/80 text-slate-200'
                          }`}
                        >
                          {idx + 1}
                        </span>
                        <span>{stepTitle}</span>
                      </div>
                      <p className="mt-0.5 pl-6 font-mono text-[10px] text-slate-400">
                        {offsetTag} · #{String(it.index).padStart(3, '0')} · {formatShortTime(ev.timestamp)}
                      </p>
                    </div>

                    <div className="text-right">
                      <span
                        className={`font-mono text-base font-bold tabular-nums ${
                          isFlagged
                            ? 'text-rose-400'
                            : isCaution
                              ? 'text-amber-300'
                              : 'text-emerald-400'
                        }`}
                      >
                        {sc.toFixed(4)}
                      </span>
                      <p
                        className={`text-[10px] font-medium ${
                          isFlagged
                            ? 'text-rose-300'
                            : isCaution
                              ? 'text-amber-300'
                              : 'text-emerald-400'
                        }`}
                      >
                        {isFlagged ? 'Anomalous' : isCaution ? 'Elevated' : 'Nominal'}
                      </p>
                    </div>
                  </div>

                  {/* Score Meter */}
                  <div className="relative h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]">
                    <div
                      className={`h-full rounded-full transition-all duration-300 ${
                        isFlagged
                          ? 'bg-rose-500'
                          : isCaution
                            ? 'bg-amber-400'
                            : 'bg-emerald-400'
                      }`}
                      style={{ width: `${scorePct}%` }}
                    />
                    <span
                      title={`Threshold ${decisionThreshold.toFixed(2)}`}
                      className="absolute top-0 bottom-0 w-0.5 bg-white/80"
                      style={{ left: `${thresholdPct}%` }}
                    />
                  </div>

                  {/* Lineage */}
                  <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs">
                    <span className="font-mono font-semibold text-slate-100">
                      {ev.process_name}
                    </span>
                    <span className="font-mono text-[10px] text-slate-500">
                      PID {ev.process_id}
                    </span>
                    <span className="text-slate-600" aria-hidden="true">←</span>
                    <span className="font-mono text-[11px] text-slate-300">
                      {ev.parent_process_name}
                    </span>
                  </div>

                  {/* Terminal Command Well */}
                  <pre
                    title={ev.command_line}
                    className="max-w-full overflow-x-auto whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-[#070B12] px-3 py-2.5 font-mono text-[11px] leading-relaxed text-slate-200"
                  >
                    <span className="mr-1.5 select-none text-teal-400">$</span>
                    {ev.command_line || 'unknown'}
                  </pre>
                </div>

                {/* Footer */}
                <div className="mt-3 flex items-center justify-between gap-2 border-t border-white/[0.06] pt-2.5 text-[11px]">
                  <span
                    className={`font-mono ${
                      isRoot ? 'font-semibold text-rose-400' : 'text-slate-400'
                    }`}
                  >
                    {ev.user} · EUID={ev.euid}
                  </span>

                  {it.is_target ? (
                    <span className="font-medium text-teal-300/80">Inspected</span>
                  ) : (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onInspectEvent(it.index);
                      }}
                      className="font-medium text-teal-300 underline-offset-2 hover:text-teal-200 hover:underline"
                    >
                      Focus #{it.index}
                    </button>
                  )}
                </div>
              </article>
            </React.Fragment>
          );
        })}
      </div>

      {showContextNote && (
        <p className="mt-4 border-t border-white/[0.06] pt-3 text-xs leading-relaxed text-slate-400">
          <strong className="font-semibold text-slate-200">Sequence context signal:</strong>{' '}
          The frozen Isolation Forest evaluates behavioral deltas across the {windowSize}-command
          window (entropy shift, token acceleration, inline execution cues, and UID/EUID
          transitions). Routine utilities inherit elevated risk when executed immediately after
          anomalous LOLBin activity or privilege changes.
        </p>
      )}

      {/* Expandable Chronological Sequence Table */}
      <div className="mt-3 border-t border-white/[0.06] pt-3">
        <button
          type="button"
          aria-expanded={forensicsExpanded}
          onClick={() => setForensicsExpanded((prev) => !prev)}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 transition hover:text-slate-100"
        >
          {forensicsExpanded ? (
            <ChevronDown className="h-3.5 w-3.5" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5" />
          )}
          <span>Chronological sequence table ({chainItems.length} commands)</span>
        </button>

        {forensicsExpanded && (
          <div className="mt-3 overflow-x-auto rounded-xl border border-white/[0.08]">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="bg-[#0B111D] text-[11px] font-medium text-slate-400">
                <tr>
                  <th className="px-3 py-2">Offset</th>
                  <th className="px-3 py-2">Event</th>
                  <th className="px-3 py-2 text-right">Score</th>
                  <th className="px-3 py-2">Status</th>
                  <th className="px-3 py-2">Process</th>
                  <th className="px-3 py-2">Parent</th>
                  <th className="px-3 py-2">UID / EUID</th>
                  <th className="px-3 py-2">Command Line</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {chainItems.map((it) => {
                  const ev = it.event;
                  const relStr =
                    it.rel_pos === 0
                      ? 'Target'
                      : `t${it.rel_pos > 0 ? `+${it.rel_pos}` : it.rel_pos}`;
                  return (
                    <tr
                      key={it.index}
                      className={it.is_target ? 'bg-teal-400/[0.06] font-medium' : 'hover:bg-white/[0.03]'}
                    >
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-200">{relStr}</td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-300">#{it.index}</td>
                      <td className="whitespace-nowrap px-3 py-2 text-right font-mono tabular-nums text-slate-200">
                        {ev._computed_score.toFixed(4)}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2">
                        <span className={ev._flagged ? 'font-semibold text-rose-400' : 'text-emerald-400'}>
                          {ev._flagged ? 'Anomalous' : 'Normal'}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-100">{ev.process_name}</td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-400">
                        {ev.parent_process_name}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono tabular-nums text-slate-300">
                        {ev.uid} / {ev.euid}
                      </td>
                      <td className="max-w-md truncate px-3 py-2 font-mono text-slate-300" title={ev.command_line}>
                        {ev.command_line}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
};
