import { Activity, FileSearch, FlaskConical, Layers, Moon, Sun, Terminal } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { ServerStatus } from './api-types';
import { api, messageOf } from './ui/api';
import { Notice, ProvenanceBadge } from './ui/parts';
import { AlertView } from './views/Alert';
import { ArchitectureView } from './views/Architecture';
import { BatchView } from './views/Batch';
import { BenchmarksView } from './views/Benchmarks';
import { LiveView } from './views/Live';

const VIEWS = [
  { id: 'live', label: 'Live feed', icon: Activity },
  { id: 'batch', label: 'Log triage', icon: FileSearch },
  { id: 'benchmarks', label: 'Benchmarks', icon: FlaskConical },
  { id: 'architecture', label: 'Architecture', icon: Layers },
] as const;
/** The address after `#`: a view name, or `alert/<id>` for the link inside a SIEM alert. */
const currentHash = () => location.hash.slice(1);

export default function App() {
  const [hash, setHash] = useState(currentHash);
  const alertId = /^alert\/([\w-]+)$/.exec(hash)?.[1];
  const view = alertId ? 'alert' : (VIEWS.find((v) => v.id === hash)?.id ?? 'live');
  const [status, setStatus] = useState<ServerStatus | null>(null);
  const [error, setError] = useState('');
  const [dark, setDark] = useState(() => localStorage.getItem('theme') === 'dark');

  useEffect(() => {
    const onHash = () => setHash(currentHash());
    addEventListener('hashchange', onHash);
    api.status().then(setStatus, (e) => setError(messageOf(e)));
    return () => removeEventListener('hashchange', onHash);
  }, []);
  useEffect(() => {
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    localStorage.setItem('theme', dark ? 'dark' : 'light');
  }, [dark]);

  return (
    <div className="shell">
      <nav className="sidebar" aria-label="Main">
        <div className="brand">
          <span className="brand-mark">
            <Terminal size={18} aria-hidden />
          </span>
          <span>
            LotL Detector
            <small>Linux auditd</small>
          </span>
        </div>
        <ul>
          {VIEWS.map(({ id, label, icon: Icon }) => (
            <li key={id}>
              <a href={`#${id}`} aria-current={view === id || (alertId && id === 'live') ? 'page' : undefined}>
                <Icon size={17} aria-hidden /> {label}
              </a>
            </li>
          ))}
        </ul>
        <div className="sidebar-foot">
          {status?.bundle && (
            <div>
              <small>Live model trained on</small>
              <ProvenanceBadge value={status.bundle.provenance} />
            </div>
          )}
          <button type="button" className="button button-quiet" onClick={() => setDark(!dark)}>
            {dark ? <Sun size={15} aria-hidden /> : <Moon size={15} aria-hidden />}
            {dark ? 'Light theme' : 'Dark theme'}
          </button>
        </div>
      </nav>
      <main>
        {error && <Notice tone="error">Cannot reach the server: {error}</Notice>}
        {status && !status.bundle && (
          <Notice tone="warning">
            No frozen model yet. Run <code>npm run cli:train</code>, then restart the server.
          </Notice>
        )}
        {alertId && <AlertView key={alertId} id={alertId} />}
        {status && view === 'live' && <LiveView status={status} />}
        {status && view === 'batch' && <BatchView status={status} />}
        {view === 'benchmarks' && <BenchmarksView />}
        {status && view === 'architecture' && <ArchitectureView status={status} />}
      </main>
    </div>
  );
}
