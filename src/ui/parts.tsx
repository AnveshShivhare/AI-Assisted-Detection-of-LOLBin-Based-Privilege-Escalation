import { Check, CircleAlert, CircleCheck, Copy, TriangleAlert } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import type { DetectorId, OperatingPoint, Provenance, TriageVerdict } from '../core/types';
import { OPERATING_POINT_LABEL, OPERATING_POINTS } from '../core/types';
import { DETECTOR_NAME } from './format';

export function PageHeader({ title, lead, children }: { title: string; lead: string; children?: ReactNode }) {
  return (
    <header className="page-header">
      <div>
        <h1>{title}</h1>
        <p>{lead}</p>
      </div>
      {children && <div className="row">{children}</div>}
    </header>
  );
}

export function Card({
  title,
  aside,
  children,
  className = '',
}: {
  title?: ReactNode;
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`card ${className}`}>
      {(title || aside) && (
        <div className="card-head">
          {title && <h2>{title}</h2>}
          {aside}
        </div>
      )}
      {children}
    </section>
  );
}

export function ProvenanceBadge({ value }: { value: Provenance }) {
  return <span className="badge badge-real">{value}</span>;
}

export function VerdictPill({ verdict }: { verdict: TriageVerdict }) {
  const [tone, Icon] =
    verdict === 'Malicious'
      ? (['critical', CircleAlert] as const)
      : verdict === 'Suspicious'
        ? (['warning', TriangleAlert] as const)
        : (['good', CircleCheck] as const);
  return (
    <span className={`pill pill-${tone}`}>
      <Icon size={13} aria-hidden /> {verdict}
    </span>
  );
}

export function Notice({ tone = 'info', children }: { tone?: 'info' | 'warning' | 'error'; children: ReactNode }) {
  return (
    <div className={`notice notice-${tone}`} role={tone === 'error' ? 'alert' : undefined}>
      {children}
    </div>
  );
}

export function Stat({ label, value, note }: { label: string; value: ReactNode; note?: ReactNode }) {
  return (
    <div className="stat">
      <span className="stat-label">{label}</span>
      <span className="stat-value">{value}</span>
      {note && <span className="stat-note">{note}</span>}
    </div>
  );
}

export function Segmented<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: ReadonlyArray<{ value: T; label: string; disabled?: boolean }>;
  onChange: (value: T) => void;
}) {
  return (
    <div className="segmented" role="group" aria-label={label}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={o.value === value}
          disabled={o.disabled}
          onClick={() => onChange(o.value)}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function DetectorSwitch({ value, onChange }: { value: DetectorId; onChange: (d: DetectorId) => void }) {
  return (
    <Segmented
      label="Detector"
      value={value}
      onChange={onChange}
      options={(['iforest', 'eif'] as const).map((d) => ({ value: d, label: DETECTOR_NAME[d] }))}
    />
  );
}

export function ThresholdSelect({
  value,
  onChange,
}: {
  value: OperatingPoint;
  onChange: (op: OperatingPoint) => void;
}) {
  return (
    <label className="field-inline">
      Threshold
      <select value={value} onChange={(e) => onChange(e.target.value as OperatingPoint)}>
        {OPERATING_POINTS.map((op) => (
          <option key={op} value={op}>
            {OPERATING_POINT_LABEL[op]}
          </option>
        ))}
      </select>
    </label>
  );
}

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="button button-quiet"
      onClick={() =>
        void navigator.clipboard.writeText(text).then(() => {
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        })
      }
    >
      {copied ? <Check size={14} aria-hidden /> : <Copy size={14} aria-hidden />}
      {copied ? 'Copied' : label}
    </button>
  );
}

export function DataTable({ head, rows }: { head: string[]; rows: ReactNode[][] }) {
  if (rows.length === 0) return <p className="muted">Not present in this capture.</p>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {head.map((h) => (
              <th key={h} scope="col">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((cells, i) => (
            <tr key={i}>
              {cells.map((c, j) => (
                <td key={j}>{c}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Details({ summary, children }: { summary: string; children: ReactNode }) {
  return (
    <details>
      <summary>{summary}</summary>
      {children}
    </details>
  );
}
