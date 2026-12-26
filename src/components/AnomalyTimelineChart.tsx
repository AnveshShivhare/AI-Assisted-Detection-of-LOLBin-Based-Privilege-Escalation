import React, { useMemo, useRef, useState } from 'react';
import type { ScoredEvent } from '../lib/pipeline/types';

interface AnomalyTimelineChartProps {
  scoredEvents: ScoredEvent[];
  selectedEventIdx: number;
  decisionThreshold: number;
  windowSize?: number;
  onSelectEventIdx: (idx: number) => void;
}

const CHART_W = 1000;
const CHART_H = 160;
const PAD_L = 42;
const PAD_R = 16;
const PAD_T = 16;
const PAD_B = 26;
const PLOT_W = CHART_W - PAD_L - PAD_R;
const PLOT_H = CHART_H - PAD_T - PAD_B;

function formatShortTime(ts: string): string {
  if (!ts) return '';
  if (ts.includes('T')) return ts.split('T')[1].replace('+00:00', 'Z').slice(0, 8);
  return ts.slice(0, 8);
}

export const AnomalyTimelineChart: React.FC<AnomalyTimelineChartProps> = ({
  scoredEvents,
  selectedEventIdx,
  decisionThreshold,
  windowSize = 3,
  onSelectEventIdx,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [hoveredBucketIdx, setHoveredBucketIdx] = useState<number | null>(null);

  const total = scoredEvents.length;

  const buckets = useMemo(() => {
    if (total === 0) return [];
    const maxBuckets = Math.min(total, 360);
    if (total <= maxBuckets) {
      return scoredEvents.map((ev) => ({
        xIdx: ev._index,
        score: ev._computed_score,
        flagged: ev._flagged,
        event: ev,
        startIdx: ev._index,
        endIdx: ev._index,
      }));
    }
    const step = total / maxBuckets;
    const list: Array<{
      xIdx: number;
      score: number;
      flagged: boolean;
      event: ScoredEvent;
      startIdx: number;
      endIdx: number;
    }> = [];
    for (let b = 0; b < maxBuckets; b++) {
      const start = Math.floor(b * step);
      const end = Math.min(total - 1, Math.floor((b + 1) * step) - 1);
      let peakEv = scoredEvents[start];
      for (let i = start + 1; i <= end; i++) {
        if (scoredEvents[i]._computed_score > peakEv._computed_score) {
          peakEv = scoredEvents[i];
        }
      }
      list.push({
        xIdx: peakEv._index,
        score: peakEv._computed_score,
        flagged: peakEv._flagged,
        event: peakEv,
        startIdx: start,
        endIdx: end,
      });
    }
    return list;
  }, [scoredEvents, total]);

  const toX = (eventIdx: number) => {
    if (total <= 1) return PAD_L + PLOT_W / 2;
    return PAD_L + (eventIdx / (total - 1)) * PLOT_W;
  };
  const toY = (score: number) => {
    const clamped = Math.max(0, Math.min(1, score));
    return PAD_T + (1 - clamped) * PLOT_H;
  };

  const { linePath, areaPath, flaggedDots } = useMemo(() => {
    if (buckets.length === 0) {
      return { linePath: '', areaPath: '', flaggedDots: [] };
    }
    const pts = buckets.map((b) => ({
      x: total <= 1 ? PAD_L + PLOT_W / 2 : PAD_L + (b.xIdx / (total - 1)) * PLOT_W,
      y: PAD_T + (1 - Math.max(0, Math.min(1, b.score))) * PLOT_H,
      b,
    }));
    const line = pts
      .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
      .join(' ');
    const baseY = PAD_T + PLOT_H;
    const area = `${line} L ${pts[pts.length - 1].x.toFixed(1)} ${baseY.toFixed(1)} L ${pts[0].x.toFixed(1)} ${baseY.toFixed(1)} Z`;

    const dots = pts
      .filter((p) => p.b.flagged)
      .sort((a, b) => b.b.score - a.b.score)
      .slice(0, 42);

    return { linePath: line, areaPath: area, flaggedDots: dots };
  }, [buckets, total]);

  const thresholdY = toY(decisionThreshold);
  const winStartIdx = Math.max(0, selectedEventIdx - (windowSize - 1));
  const winEndIdx = Math.min(Math.max(0, total - 1), selectedEventIdx);
  const bandX1 = toX(winStartIdx);
  const bandX2 = toX(winEndIdx);
  const bandX = Math.max(PAD_L, Math.min(bandX1, bandX2) - 4);
  const bandW = Math.max(10, Math.abs(bandX2 - bandX1) + 8);

  const selectedEv = scoredEvents[selectedEventIdx];
  const hovered = hoveredBucketIdx !== null ? buckets[hoveredBucketIdx] : null;

  const findNearestBucket = (clientX: number) => {
    const svg = svgRef.current;
    if (!svg || buckets.length === 0) return null;
    const rect = svg.getBoundingClientRect();
    const relX = ((clientX - rect.left) / rect.width) * CHART_W;
    const clampedX = Math.max(PAD_L, Math.min(PAD_L + PLOT_W, relX));
    const ratio = (clampedX - PAD_L) / PLOT_W;
    const targetEventIdx = ratio * Math.max(0, total - 1);
    let bestIdx = 0;
    let bestDist = Infinity;
    for (let i = 0; i < buckets.length; i++) {
      const dist = Math.abs(buckets[i].xIdx - targetEventIdx);
      if (dist < bestDist) {
        bestDist = dist;
        bestIdx = i;
      }
    }
    return bestIdx;
  };

  const handleMouseMove = (e: React.MouseEvent<SVGSVGElement>) => {
    setHoveredBucketIdx(findNearestBucket(e.clientX));
  };

  const handleClick = (e: React.MouseEvent<SVGSVGElement>) => {
    const idx = findNearestBucket(e.clientX);
    if (idx !== null && buckets[idx]) {
      onSelectEventIdx(buckets[idx].event._index);
    }
  };

  const yTicks = [0, 0.25, 0.5, 0.75, 1];
  const xTickIndices =
    total > 1
      ? [0, Math.floor((total - 1) * 0.25), Math.floor((total - 1) * 0.5), Math.floor((total - 1) * 0.75), total - 1]
      : [0];

  const tooltipLeftPct = hovered
    ? Math.max(4, Math.min(72, ((toX(hovered.xIdx) - PAD_L) / PLOT_W) * 100))
    : 0;

  return (
    <section
      aria-label="Stream Anomaly Timeline"
      className="kestrel-surface rounded-2xl p-5"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold tracking-tight text-slate-100">
            Stream Anomaly Timeline
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Full-stream Isolation Forest scoring. Click any spike to jump straight to its {windowSize}-command window.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-3.5 rounded bg-teal-400" aria-hidden="true" />
            Anomaly score
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0 w-3.5 border-t border-dashed border-rose-400" aria-hidden="true" />
            <span className="font-mono tabular-nums">Threshold {decisionThreshold.toFixed(2)}</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-2.5 w-2.5 rounded-xs bg-teal-400/20 ring-1 ring-teal-400/50" aria-hidden="true" />
            <span className="font-mono tabular-nums">Active {windowSize}-cmd window</span>
          </span>
        </div>
      </div>

      <div className="kestrel-inset relative rounded-xl px-2 pt-2 pb-1">
        <svg
          ref={svgRef}
          viewBox={`0 0 ${CHART_W} ${CHART_H}`}
          className="h-[156px] w-full cursor-crosshair select-none overflow-visible"
          role="img"
          aria-label={`Anomaly score timeline across ${total} events with threshold ${decisionThreshold.toFixed(2)}`}
          onMouseMove={handleMouseMove}
          onMouseLeave={() => setHoveredBucketIdx(null)}
          onClick={handleClick}
        >
          <defs>
            <linearGradient id="kestrelAreaGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#2dd4bf" stopOpacity="0.28" />
              <stop offset="100%" stopColor="#2dd4bf" stopOpacity="0.01" />
            </linearGradient>
            <linearGradient id="kestrelDangerGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#f43f5e" stopOpacity="0.18" />
              <stop offset="100%" stopColor="#f43f5e" stopOpacity="0.01" />
            </linearGradient>
          </defs>

          {/* Subtle rose zone above threshold */}
          <rect
            x={PAD_L}
            y={PAD_T}
            width={PLOT_W}
            height={Math.max(0, thresholdY - PAD_T)}
            fill="url(#kestrelDangerGrad)"
          />

          {/* Horizontal gridlines */}
          {yTicks.map((t) => {
            const y = toY(t);
            return (
              <g key={t}>
                <line
                  x1={PAD_L}
                  y1={y}
                  x2={PAD_L + PLOT_W}
                  y2={y}
                  stroke={t === 0 ? 'rgba(148,163,184,0.28)' : 'rgba(148,163,184,0.1)'}
                  strokeWidth={t === 0 ? 1 : 0.75}
                />
                <text
                  x={PAD_L - 8}
                  y={y + 3.5}
                  textAnchor="end"
                  className="fill-slate-500 font-mono text-[10px]"
                >
                  {t.toFixed(2)}
                </text>
              </g>
            );
          })}

          {/* Active 3-command window highlight */}
          {total > 0 && (
            <rect
              x={bandX}
              y={PAD_T}
              width={bandW}
              height={PLOT_H}
              rx={3}
              fill="#2dd4bf"
              fillOpacity={0.14}
              stroke="#2dd4bf"
              strokeOpacity={0.55}
              strokeWidth={1}
            />
          )}

          {/* Area & Line */}
          {areaPath && <path d={areaPath} fill="url(#kestrelAreaGrad)" />}
          {linePath && (
            <path
              d={linePath}
              fill="none"
              stroke="#2dd4bf"
              strokeWidth={1.35}
              strokeLinejoin="round"
            />
          )}

          {/* Dashed threshold */}
          <line
            x1={PAD_L}
            y1={thresholdY}
            x2={PAD_L + PLOT_W}
            y2={thresholdY}
            stroke="#fb7185"
            strokeWidth={1.15}
            strokeDasharray="4 4"
          />

          {/* Top anomaly markers */}
          {flaggedDots.map((dot) => (
            <circle
              key={dot.b.event._index}
              cx={dot.x}
              cy={dot.y}
              r={2.5}
              fill="#fb7185"
              fillOpacity={0.85}
            />
          ))}

          {/* Active target marker */}
          {selectedEv && (
            <g>
              <line
                x1={toX(selectedEv._index)}
                y1={PAD_T}
                x2={toX(selectedEv._index)}
                y2={PAD_T + PLOT_H}
                stroke="#2dd4bf"
                strokeWidth={1.25}
              />
              <circle
                cx={toX(selectedEv._index)}
                cy={toY(selectedEv._computed_score)}
                r={5.5}
                fill="#0b0f17"
                stroke={selectedEv._flagged ? '#fb7185' : '#2dd4bf'}
                strokeWidth={2.5}
              />
            </g>
          )}

          {/* Hover crosshair */}
          {hovered && (
            <g className="pointer-events-none">
              <line
                x1={toX(hovered.xIdx)}
                y1={PAD_T}
                x2={toX(hovered.xIdx)}
                y2={PAD_T + PLOT_H}
                stroke="#94a3b8"
                strokeWidth={1}
                strokeDasharray="2 2"
              />
              <circle
                cx={toX(hovered.xIdx)}
                cy={toY(hovered.score)}
                r={4}
                fill={hovered.flagged ? '#fb7185' : '#2dd4bf'}
                stroke="#0b0f17"
                strokeWidth={1.5}
              />
            </g>
          )}

          {/* X ticks */}
          {xTickIndices.map((idx) => (
            <text
              key={idx}
              x={toX(idx)}
              y={CHART_H - 6}
              textAnchor={idx === 0 ? 'start' : idx === total - 1 ? 'end' : 'middle'}
              className="fill-slate-500 font-mono text-[10px]"
            >
              #{idx}
            </text>
          ))}
        </svg>

        {hovered && (
          <div
            className="pointer-events-none absolute top-3 z-20 w-64 rounded-xl border border-white/[0.12] bg-[#0D131F]/95 p-3 text-[11px] shadow-2xl backdrop-blur-md"
            style={{ left: `${tooltipLeftPct}%` }}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono font-semibold text-slate-100">
                #{hovered.event._index} · {hovered.event.process_name}
              </span>
              <span
                className={`font-mono font-semibold tabular-nums ${
                  hovered.flagged ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {hovered.score.toFixed(4)}
              </span>
            </div>
            <p className="mt-1 truncate font-mono text-[10px] text-slate-300">
              {hovered.event.command_line}
            </p>
            <p className="mt-1 font-mono text-[10px] text-slate-500">
              {formatShortTime(hovered.event.timestamp)} · EUID={hovered.event.euid}
              {hovered.startIdx !== hovered.endIdx
                ? ` · peak #${hovered.startIdx}–#${hovered.endIdx}`
                : ''}
            </p>
          </div>
        )}
      </div>
    </section>
  );
};
