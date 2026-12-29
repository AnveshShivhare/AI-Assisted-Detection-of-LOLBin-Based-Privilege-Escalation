import type { DetectorId } from '../core/types';
import type { Rate } from '../eval/metrics';

export const DETECTOR_NAME: Record<DetectorId, string> = {
  iforest: 'Isolation Forest',
  eif: 'Extended IF',
};

export const whole = (n: number) => n.toLocaleString('en-GB');
export const score = (n: number | null | undefined) => (n == null ? '–' : n.toFixed(3));
export const percent = (n: number | null | undefined, digits = 1) =>
  n == null ? '–' : `${(n * 100).toFixed(digits)}%`;
export const outOf = (r: Rate) => (r.rate === null ? '–' : `${percent(r.rate)} (${r.hits}/${r.total})`);
export const interval = (r: Rate) =>
  r.ci95 ? `95% interval ${percent(r.ci95[0], 0)} to ${percent(r.ci95[1], 0)}` : '';
export const clock = (iso: string) => iso.slice(11, 19);
export const day = (iso: string) =>
  new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
export const size = (bytes: number) =>
  bytes >= 1e6 ? `${(bytes / 1e6).toFixed(1)} MB` : `${Math.max(1, Math.round(bytes / 1e3))} KB`;
/** `audit_ses_12` → `12` */
export const sessionName = (id: string) => id.replace('audit_ses_', '');
