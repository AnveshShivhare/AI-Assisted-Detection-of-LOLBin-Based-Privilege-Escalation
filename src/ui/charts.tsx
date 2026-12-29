import { HISTOGRAM } from '../api-types';
import type { DetectorId, FeatureDeviation } from '../core/types';
import type { Rate } from '../eval/metrics';
import { interval, percent, score, whole } from './format';

/** One colour per model everywhere: Isolation Forest, Extended IF, then anything supervised. */
export type SeriesKey = DetectorId | 'supervised';
export const SERIES_COLOR: Record<SeriesKey, string> = {
  iforest: 'var(--series-1)',
  eif: 'var(--series-2)',
  supervised: 'var(--series-3)',
};

export function Legend({ items }: { items: Array<{ key: SeriesKey; label: string }> }) {
  return (
    <ul className="legend">
      {items.map((i) => (
        <li key={i.key}>
          <span className="swatch" style={{ background: SERIES_COLOR[i.key] }} />
          {i.label}
        </li>
      ))}
    </ul>
  );
}

export interface RateBar {
  series: SeriesKey;
  name: string;
  value: Rate;
}

/** Horizontal bars on a fixed 0–100% axis, with the count and interval on hover or focus. */
export function RateBars({ rows }: { rows: Array<{ label: string; bars: RateBar[] }> }) {
  return (
    <div className="bars">
      {rows.map((row) => (
        <div className="bars-row" key={row.label}>
          <span className="bars-label">{row.label}</span>
          <div className="bars-plot">
            {row.bars.map((bar) => (
              <div
                key={bar.name}
                className="bar-slot"
                tabIndex={0}
                data-tip={`${bar.name}: ${bar.value.hits} of ${bar.value.total}. ${interval(bar.value)}`}
              >
                <span
                  className="bar"
                  style={{ width: `${(bar.value.rate ?? 0) * 88}%`, background: SERIES_COLOR[bar.series] }}
                />
                <span className="bar-value">{percent(bar.value.rate, 0)}</span>
              </div>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}

export function Histogram({
  bins,
  threshold,
  detector,
}: {
  bins: number[];
  threshold: number;
  detector: DetectorId;
}) {
  const width = 1100;
  const height = 190;
  const base = 162;
  const step = width / bins.length;
  const peak = Math.max(...bins, 1);
  const position = ((threshold - HISTOGRAM.from) / (HISTOGRAM.step * HISTOGRAM.bins)) * width;
  const flip = position > width * 0.7;
  return (
    <svg className="histogram" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Distribution of anomaly scores">
      <line x1={0} x2={width} y1={base} y2={base} className="axis" />
      {bins.map((count, i) => {
        const from = HISTOGRAM.from + i * HISTOGRAM.step;
        // Rare high scores matter most here, so a non-empty bin is never drawn thinner than 2px.
        const h = count === 0 ? 0 : Math.max(2, (count / peak) * (base - 22));
        return (
          <g key={i}>
            <rect
              x={i * step + 1}
              y={base - h}
              width={step - 2}
              height={h}
              rx={2}
              fill={from >= threshold ? SERIES_COLOR[detector] : 'var(--mark-muted)'}
            />
            <rect x={i * step} y={0} width={step} height={base} fill="transparent">
              <title>{`${whole(count)} events scored ${from.toFixed(2)} to ${(from + HISTOGRAM.step).toFixed(2)}`}</title>
            </rect>
          </g>
        );
      })}
      <line x1={position} x2={position} y1={12} y2={base} className="reference" />
      <text x={position + (flip ? -6 : 6)} y={20} textAnchor={flip ? 'end' : 'start'} className="chart-text">
        threshold {score(threshold)}
      </text>
      {[0.3, 0.4, 0.5, 0.6, 0.7, 0.8].map((tick) => (
        <text key={tick} x={((tick - 0.3) / 0.6) * width} y={base + 17} textAnchor={tick === 0.3 ? 'start' : 'middle'} className="chart-text">
          {tick.toFixed(1)}
        </text>
      ))}
    </svg>
  );
}

/** How far each feature sits from the benign mean, in benign standard deviations. */
export function DeviationBars({ features }: { features: FeatureDeviation[] }) {
  const largest = Math.max(...features.map((f) => Math.min(Math.abs(f.z_score), 12)), 3);
  return (
    <div className="deviations">
      {features.map((f) => {
        const share = (Math.min(Math.abs(f.z_score), 12) / largest) * 50;
        return (
          <div className="deviation" key={f.feature} title={`value ${f.value}, benign mean ${f.benign_mean}`}>
            <code>{f.feature}</code>
            <div className="deviation-plot">
              <span
                className={f.z_score < 0 ? 'low' : 'high'}
                style={{ width: `${share}%`, [f.z_score < 0 ? 'right' : 'left']: '50%' }}
              />
            </div>
            <span className="deviation-value">
              {f.constant_in_training ? 'never varied' : `${f.z_score > 0 ? '+' : ''}${f.z_score.toFixed(1)} σ`}
            </span>
          </div>
        );
      })}
    </div>
  );
}
