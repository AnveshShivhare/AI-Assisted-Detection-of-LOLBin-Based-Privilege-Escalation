import type {
  EventDetail,
  EventPage,
  RunSummary,
  ServerStatus,
  StoredLog,
  TriageResponse,
  WazuhFile,
  WebhookInfo,
} from '../api-types';
import type { DetectorId, OperatingPoint, TriageMode } from '../core/types';
import type { EvaluationReport } from '../eval/evaluate';
import type { AlertDossier } from '../siem/dossiers';
import type { LiveSettings } from '../siem/pipeline';

async function call<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, init);
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as { error?: string } | null;
    throw new Error(body?.error ?? `The server replied ${response.status}.`);
  }
  return response.json() as Promise<T>;
}
const send = <T>(method: string, url: string, body: unknown = {}) =>
  call<T>(url, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

export interface EventQuery {
  detector: DetectorId;
  operating_point: OperatingPoint;
  flagged: boolean;
  sort: 'score' | 'time';
  search: string;
  offset: number;
  limit: number;
}

export const api = {
  status: () => call<ServerStatus>('/api/status'),
  logs: () => call<StoredLog[]>('/api/logs'),
  report: () => call<EvaluationReport | null>('/api/report'),
  wazuh: () => call<WazuhFile[]>('/api/wazuh'),
  scoreStored: (id: string) => send<RunSummary>('POST', '/api/score/stored', { id }),
  scoreUpload: (file: File) =>
    call<RunSummary>(`/api/score/upload?${new URLSearchParams({ name: file.name })}`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: file,
    }),
  events: (run: string, q: EventQuery) =>
    call<EventPage>(
      `/api/runs/${run}/events?${new URLSearchParams({
        detector: q.detector,
        operating_point: q.operating_point,
        flagged: q.flagged ? '1' : '0',
        sort: q.sort,
        search: q.search,
        offset: String(q.offset),
        limit: String(q.limit),
      })}`
    ),
  event: (run: string, index: number) => call<EventDetail>(`/api/runs/${run}/events/${index}`),
  triage: (
    run: string,
    index: number,
    body: { detector: DetectorId; operating_point: OperatingPoint; mode: TriageMode }
  ) => send<TriageResponse>('POST', `/api/runs/${run}/events/${index}/triage`, body),
  alert: (id: string) => call<AlertDossier>(`/api/siem/alerts/${encodeURIComponent(id)}`),
  settings: (settings: LiveSettings) => send<LiveSettings>('PUT', '/api/siem/settings', settings),
  webhook: (url: string) => send<WebhookInfo>('PUT', '/api/siem/webhook', { url }),
  clear: () => send('POST', '/api/siem/clear'),
  startReplay: (id: string, speed: number) => send('POST', '/api/replay/start', { id, speed }),
  stopReplay: () => send('POST', '/api/replay/stop'),
};

export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
