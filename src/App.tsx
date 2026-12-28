import React, { useEffect, useState } from 'react';
import { BarChart3, Cpu, FileSearch, Radio, Shield } from 'lucide-react';
import type { BundleSummary } from './core/types';
import { LiveSiemFeedView } from './components/LiveSiemFeedView';
import { BatchTriageView } from './components/BatchTriageView';
import { BenchmarksView } from './components/BenchmarksView';
import { ArchitectureAuditView } from './components/ArchitectureAuditView';

type ActiveView = 'live' | 'batch' | 'benchmarks' | 'audit';

interface SourcesResponse {
  available_logs: string[];
  available_legacy_json: string[];
  active_bundle: BundleSummary;
  gemini_configured: boolean;
}

export function App() {
  const [view, setView] = useState<ActiveView>('live');
  const [sources, setSources] = useState<SourcesResponse | null>(null);

  useEffect(() => {
    fetch('/api/sources')
      .then((r) => r.json())
      .then((data: SourcesResponse) => setSources(data))
      .catch(() => {});
  }, []);

  const navItems: Array<{ id: ActiveView; label: string; sub: string; icon: React.ReactNode }> = [
    {
      id: 'live',
      label: 'Live EDR → SIEM Feed',
      sub: 'SSE alerts & replay',
      icon: <Radio className="w-4 h-4" />,
    },
    {
      id: 'batch',
      label: 'Batch Log Triage',
      sub: 'iForest vs EIF (.log)',
      icon: <FileSearch className="w-4 h-4" />,
    },
    {
      id: 'benchmarks',
      label: 'Academic Benchmarks',
      sub: 'Exp 1–4 segregated',
      icon: <BarChart3 className="w-4 h-4" />,
    },
    {
      id: 'audit',
      label: 'Architecture & Audit',
      sub: 'Frozen SHA & limits',
      icon: <Cpu className="w-4 h-4" />,
    },
  ];

  const activeBundle = sources?.active_bundle || null;

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-slate-900 flex flex-col">
      {/* Compact Light Utilitarian Header */}
      <header className="bg-white border-b border-slate-200 sticky top-0 z-20">
        <div className="max-w-[1440px] mx-auto px-4 lg:px-6 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-7 h-7 bg-slate-900 text-white flex items-center justify-center shrink-0">
              <Shield className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h1 className="text-sm font-extrabold tracking-tight text-slate-900 truncate">
                AI-EDR Threat Hunting Console
              </h1>
              <p className="text-[11px] text-slate-500 truncate">
                Linux <code className="text-slate-700">auditd</code> Semi-Supervised Novelty Detection · Option B Live SIEM
              </p>
            </div>
          </div>

          <div className="hidden sm:flex items-center gap-3 text-xs shrink-0">
            {activeBundle && (
              <>
                <span className="font-mono text-[11px] text-slate-500">
                  SHA {activeBundle.sha256.slice(0, 10)}…
                </span>
                <span
                  className={`font-semibold uppercase tracking-wider text-[10px] px-2 py-0.5 border ${
                    activeBundle.provenance === 'REAL_AUDITD'
                      ? 'bg-emerald-50 border-emerald-300 text-emerald-800'
                      : 'bg-amber-50 border-amber-300 text-amber-800'
                  }`}
                >
                  {activeBundle.provenance}
                </span>
              </>
            )}
          </div>
        </div>
      </header>

      <div className="max-w-[1440px] w-full mx-auto flex-1 flex flex-col lg:flex-row">
        {/* Clean Light Left Navigation Rail */}
        <aside className="lg:w-60 shrink-0 bg-white lg:bg-transparent border-b lg:border-b-0 lg:border-r border-slate-200 px-3 py-3 lg:py-5">
          <nav className="flex lg:flex-col gap-1 overflow-x-auto">
            {navItems.map((item) => {
              const active = view === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setView(item.id)}
                  className={`flex items-center gap-2.5 px-3 py-2 text-left transition-colors shrink-0 cursor-pointer border-l-2 ${
                    active
                      ? 'bg-white border-slate-900 text-slate-900 font-semibold'
                      : 'border-transparent text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                  }`}
                >
                  <span className={active ? 'text-slate-900' : 'text-slate-400'}>
                    {item.icon}
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs leading-tight whitespace-nowrap">{item.label}</div>
                    <div className="text-[10px] text-slate-500 hidden lg:block mt-0.5">
                      {item.sub}
                    </div>
                  </div>
                </button>
              );
            })}
          </nav>

          {activeBundle && (
            <div className="hidden lg:block mt-6 mx-1 p-3 panel-surface text-[11px] space-y-1">
              <div className="font-semibold text-slate-900">Frozen Dual Engine</div>
              <div className="font-mono text-slate-600 tabular-nums">
                iForest: {activeBundle.iforest_trees} trees
              </div>
              <div className="font-mono text-slate-600 tabular-nums">
                EIF: {activeBundle.eif_trees} oblique
              </div>
              <div className="font-mono text-slate-600">
                Window: N={activeBundle.window_size} ({activeBundle.window_scope})
              </div>
              <div className="text-[10px] text-emerald-700 font-medium pt-1 border-t border-slate-100">
                Zero-refit enforced at inference
              </div>
            </div>
          )}
        </aside>

        {/* Main Content Canvas */}
        <main className="flex-1 min-w-0 p-4 lg:p-6">
          {view === 'live' && (
            <LiveSiemFeedView geminiConfigured={Boolean(sources?.gemini_configured)} />
          )}
          {view === 'batch' && (
            <BatchTriageView
              availableLogs={sources?.available_logs || []}
              availableLegacyJson={sources?.available_legacy_json || []}
              geminiConfigured={Boolean(sources?.gemini_configured)}
            />
          )}
          {view === 'benchmarks' && <BenchmarksView />}
          {view === 'audit' && <ArchitectureAuditView bundle={activeBundle} />}
        </main>
      </div>
    </div>
  );
}

export default App;
