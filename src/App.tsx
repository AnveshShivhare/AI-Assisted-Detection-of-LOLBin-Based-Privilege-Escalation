import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Loader2, Menu } from 'lucide-react';
import {
  Sidebar,
  type NavTab,
  type ProviderMode,
  type SourceCategory,
} from './components/Sidebar';
import { LiveTriageView } from './components/LiveTriageView';
import {
  AcademicBenchmarksView,
  type BenchmarksApiPayload,
} from './components/AcademicBenchmarksView';
import { SystemArchitectureView } from './components/SystemArchitectureView';
import type {
  AnomalyPayload,
  BundleListItem,
  DataProvenance,
  PipelineModelInfo,
  ScoreResponse,
  ScoredEvent,
  SOCExplanation,
  SourcesResponse,
} from './lib/pipeline/types';

export default function App() {
  const [navChoice, setNavChoice] = useState<NavTab>('Live Triage');
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);

  // Source & parameter controls
  const [availableLogs, setAvailableLogs] = useState<string[]>([]);
  const [availableJson, setAvailableJson] = useState<string[]>([]);
  const [availableBundles, setAvailableBundles] = useState<BundleListItem[]>([]);
  const [activeBundle, setActiveBundle] = useState<string>('');
  const [sourceCategory, setSourceCategory] = useState<SourceCategory>('synthetic');
  const [selectedFile, setSelectedFile] = useState<string>('full_evaluation_dataset.json');
  const [uploadedFileName, setUploadedFileName] = useState<string>('');
  const [uploadedContent, setUploadedContent] = useState<string>('');
  const [decisionThreshold, setDecisionThreshold] = useState<number>(0.5);
  const [maxEvents, setMaxEvents] = useState<number>(5000);
  const [providerMode, setProviderMode] = useState<ProviderMode>('offline');
  const [serverLlmProviders, setServerLlmProviders] = useState({
    openai: false,
    groq: false,
    anthropic: false,
  });

  // Pipeline state
  const [modelInfo, setModelInfo] = useState<PipelineModelInfo>({
    n_estimators: 150,
    contamination: 0.025,
    window_size: 3,
    benign_training_events: 0,
    feature_count: 46,
    provenance: 'SYNTHETIC',
    bundle_name: 'loading…',
    bundle_sha256: '',
    trained_at: '',
    nlp_method: 'truncated_svd_power_iter',
    zero_refit_enforced: true,
  });
  const [provenance, setProvenance] = useState<string>('Initializing frozen bundle…');
  const [datasetProvenance, setDatasetProvenance] = useState<DataProvenance | 'UPLOADED'>('SYNTHETIC');
  const [scoredEvents, setScoredEvents] = useState<ScoredEvent[]>([]);
  const [stats, setStats] = useState({
    total_events: 0,
    flagged_count: 0,
    normal_count: 0,
    peak_score: 0,
    highest_anomaly_index: 0,
  });
  const [loadingTelemetry, setLoadingTelemetry] = useState<boolean>(true);
  const [telemetryError, setTelemetryError] = useState<string | null>(null);

  // Selected anomaly dossier & SOC explanation
  const [selectedEventIdx, setSelectedEventIdx] = useState<number>(0);
  const [explanation, setExplanation] = useState<SOCExplanation | null>(null);
  const [explaining, setExplaining] = useState<boolean>(false);

  // Academic benchmarks
  const [benchmarksData, setBenchmarksData] = useState<BenchmarksApiPayload | null>(null);
  const [loadingBenchmarks, setLoadingBenchmarks] = useState<boolean>(false);

  // 1. Discover available telemetry sources, frozen bundles, and model metadata
  useEffect(() => {
    let active = true;
    fetch('/api/sources')
      .then((res) => res.json())
      .then((data: SourcesResponse) => {
        if (!active) return;
        setAvailableLogs(data.available_logs || []);
        setAvailableJson(data.available_json || []);
        setAvailableBundles(data.available_bundles || []);
        if (data.active_bundle) setActiveBundle(data.active_bundle);
        if (data.model_info) setModelInfo(data.model_info);
        if (data.server_llm_providers) setServerLlmProviders(data.server_llm_providers);

        if (data.available_logs && data.available_logs.length > 0) {
          setSourceCategory('auditd');
          setSelectedFile(data.available_logs[0]);
        } else if (data.available_json && data.available_json.length > 0) {
          setSourceCategory('synthetic');
          setSelectedFile(data.available_json[0]);
        }
      })
      .catch((err) => {
        if (!active) return;
        setTelemetryError(`Failed to load telemetry sources: ${String(err)}`);
      });

    return () => {
      active = false;
    };
  }, []);

  const handleSourceCategoryChange = (cat: SourceCategory) => {
    setSourceCategory(cat);
    if (cat === 'auditd') {
      setSelectedFile(availableLogs[0] || '');
    } else if (cat === 'synthetic') {
      setSelectedFile(availableJson[0] || '');
    }
  };

  const handleUploadFile = (name: string, content: string) => {
    setUploadedFileName(name);
    setUploadedContent(content);
    setSourceCategory('upload');
  };

  // 2. Score telemetry stream using strictly frozen zero-refit bundle
  useEffect(() => {
    if (sourceCategory === 'synthetic' && !selectedFile) return;

    const controller = new AbortController();
    setLoadingTelemetry(true);
    setTelemetryError(null);

    fetch('/api/telemetry/score', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: controller.signal,
      body: JSON.stringify({
        sourceType: sourceCategory,
        selectedFile,
        bundleName: activeBundle || undefined,
        uploadedContent: sourceCategory === 'upload' ? uploadedContent : undefined,
        threshold: decisionThreshold,
        maxEvents,
      }),
    })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data: ScoreResponse) => {
        setProvenance(data.provenance);
        if (data.dataset_provenance) setDatasetProvenance(data.dataset_provenance);
        if (data.model_info) setModelInfo(data.model_info);
        setScoredEvents(data.events || []);
        setStats(data.stats);
        setSelectedEventIdx(
          data.stats.flagged_count > 0 ? data.stats.highest_anomaly_index : 0
        );
        setLoadingTelemetry(false);
      })
      .catch((err) => {
        if ((err as Error).name === 'AbortError') return;
        setTelemetryError(`Scoring failed: ${String(err)}`);
        setLoadingTelemetry(false);
      });

    return () => controller.abort();
  }, [sourceCategory, selectedFile, activeBundle, uploadedContent, decisionThreshold, maxEvents]);

  // 3. Fetch SOC Attribution Explanation for selected event (strictly stripped payload)
  const fetchExplanation = useCallback(
    async (ev: ScoredEvent, mode: ProviderMode, signal: AbortSignal) => {
      setExplaining(true);
      const payload: AnomalyPayload = {
        event_id: ev.event_id,
        timestamp: ev.timestamp,
        os_type: ev.os_type,
        process_name: ev.process_name,
        parent_process_name: ev.parent_process_name,
        command_line: ev.command_line,
        session_id: ev.session_id,
        anomaly_score: ev._computed_score,
        flagged_by_engine: 'IsolationForest_v1.0',
        top_feature_deviations: ev._top_deviations || [],
        sliding_window_commands: ev._sliding_window_commands || [],
      };

      try {
        const res = await fetch('/api/explain', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal,
          body: JSON.stringify({ payload, providerMode: mode }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = (await res.json()) as SOCExplanation;
        setExplanation(data);
      } catch (err) {
        if ((err as Error).name === 'AbortError') return;
        setExplanation(null);
      } finally {
        if (!signal.aborted) setExplaining(false);
      }
    },
    []
  );

  useEffect(() => {
    const ev = scoredEvents[selectedEventIdx];
    if (!ev) {
      setExplanation(null);
      return;
    }
    const controller = new AbortController();
    fetchExplanation(ev, providerMode, controller.signal);
    return () => controller.abort();
  }, [scoredEvents, selectedEventIdx, providerMode, fetchExplanation]);

  // 4. Load academic benchmarks on demand
  useEffect(() => {
    if (navChoice !== 'Academic Benchmarks' || benchmarksData !== null) return;
    let active = true;
    setLoadingBenchmarks(true);
    fetch('/api/benchmarks')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!active) return;
        setBenchmarksData(
          data || {
            real_auditd: null,
            synthetic: null,
            legacy_summary: null,
            summary: null,
            figures: {
              isolated_vs_sliding_window: false,
              tier_performance_benchmark: false,
            },
          }
        );
        setLoadingBenchmarks(false);
      })
      .catch(() => {
        if (!active) return;
        setBenchmarksData({
          real_auditd: null,
          synthetic: null,
          legacy_summary: null,
          summary: null,
          figures: {
            isolated_vs_sliding_window: false,
            tier_performance_benchmark: false,
          },
        });
        setLoadingBenchmarks(false);
      });
    return () => {
      active = false;
    };
  }, [navChoice, benchmarksData]);

  const isRealData = datasetProvenance === 'REAL_AUDITD';
  const isRealModel = modelInfo.provenance === 'REAL_AUDITD';

  return (
    <div className="flex min-h-screen bg-[#0B0F17] text-slate-100">
      <Sidebar
        navChoice={navChoice}
        onNavChange={setNavChoice}
        sourceCategory={sourceCategory}
        onSourceCategoryChange={handleSourceCategoryChange}
        availableLogs={availableLogs}
        availableJson={availableJson}
        availableBundles={availableBundles}
        activeBundle={activeBundle}
        onActiveBundleChange={setActiveBundle}
        selectedFile={selectedFile}
        onSelectedFileChange={setSelectedFile}
        uploadedFileName={uploadedFileName}
        onUploadFile={handleUploadFile}
        decisionThreshold={decisionThreshold}
        onDecisionThresholdChange={setDecisionThreshold}
        maxEvents={maxEvents}
        onMaxEventsChange={setMaxEvents}
        providerMode={providerMode}
        onProviderModeChange={setProviderMode}
        serverLlmProviders={serverLlmProviders}
        mobileOpen={mobileSidebarOpen}
        onCloseMobile={() => setMobileSidebarOpen(false)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Sticky Sleek Command Topbar */}
        <header className="sticky top-0 z-30 border-b border-white/[0.07] bg-[#0B0F17]/85 backdrop-blur-md">
          <div className="mx-auto flex w-full max-w-[1440px] flex-wrap items-center justify-between gap-4 px-4 py-3.5 sm:px-6 lg:px-8">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                aria-label="Open navigation"
                onClick={() => setMobileSidebarOpen(true)}
                className="rounded-lg border border-white/[0.1] p-1.5 text-slate-300 hover:bg-white/[0.05] lg:hidden"
              >
                <Menu className="h-5 w-5" />
              </button>
              <div className="flex items-center gap-2 text-sm min-w-0">
                <span className="font-semibold tracking-tight text-slate-100 whitespace-nowrap">
                  Kestrel EDR
                </span>
                <span aria-hidden="true" className="text-slate-600">/</span>
                <h1 className="truncate font-medium text-teal-300 whitespace-nowrap">
                  {navChoice}
                </h1>
              </div>
            </div>

            {/* Quiet Unboxed Provenance Strip */}
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-400">
              <span className={isRealData ? 'font-medium text-emerald-400' : 'font-medium text-amber-300'}>
                Data: {datasetProvenance}
              </span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <code className="max-w-[240px] truncate font-mono text-slate-300" title={provenance}>
                {provenance}
              </code>
              <span aria-hidden="true" className="hidden text-slate-600 sm:inline">·</span>
              <span className={`hidden sm:inline ${isRealModel ? 'font-medium text-emerald-400' : 'font-medium text-amber-300'}`}>
                Model: {modelInfo.provenance}
              </span>
              <span aria-hidden="true" className="hidden text-slate-600 md:inline">·</span>
              <span className="hidden font-mono tabular-nums text-slate-400 md:inline">
                {modelInfo.n_estimators} trees · N={modelInfo.window_size} · {modelInfo.feature_count} features
              </span>
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {/* Active View */}
          {navChoice === 'Live Triage' && (
            <>
              {telemetryError ? (
                <div className="flex items-center gap-2.5 rounded-2xl border border-rose-500/30 bg-rose-500/10 p-5 text-sm text-rose-200">
                  <AlertCircle className="h-5 w-5 shrink-0 text-rose-400" />
                  <span>{telemetryError}</span>
                </div>
              ) : loadingTelemetry ? (
                <div className="kestrel-surface flex items-center gap-3 rounded-2xl p-10 text-sm text-slate-300">
                  <Loader2 className="h-5 w-5 animate-spin text-teal-400" />
                  <span>
                    Scoring telemetry with frozen Isolation Forest bundle (zero refitting)…
                  </span>
                </div>
              ) : scoredEvents.length === 0 ? (
                <div className="rounded-2xl border border-amber-400/25 bg-amber-500/[0.08] p-6 text-sm text-amber-100">
                  <h2 className="font-semibold">No Telemetry Events Available</h2>
                  <p className="mt-1.5 text-xs leading-relaxed text-amber-200/85">
                    Select a captured Linux <code className="font-mono">.log</code> file, upload raw
                    auditd output from the Ubuntu VM capture kit, or switch to the Synthetic
                    Reference suite in the side console.
                  </p>
                </div>
              ) : (
                <LiveTriageView
                  scoredEvents={scoredEvents}
                  stats={stats}
                  decisionThreshold={decisionThreshold}
                  windowSize={modelInfo.window_size}
                  selectedEventIdx={selectedEventIdx}
                  onSelectEventIdx={setSelectedEventIdx}
                  explanation={explanation}
                  explaining={explaining}
                />
              )}
            </>
          )}

          {navChoice === 'Academic Benchmarks' && (
            <AcademicBenchmarksView
              data={benchmarksData}
              loading={loadingBenchmarks}
              onRefresh={() => setBenchmarksData(null)}
            />
          )}

          {navChoice === 'System Architecture' && (
            <SystemArchitectureView modelInfo={modelInfo} />
          )}
        </main>
      </div>
    </div>
  );
}
