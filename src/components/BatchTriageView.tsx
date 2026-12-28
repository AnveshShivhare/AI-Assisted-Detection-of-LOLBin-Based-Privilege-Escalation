import React, { useMemo, useState } from 'react';
import { AlertTriangle, ArrowRight, FileUp, ShieldCheck } from 'lucide-react';
import type {
  DataProvenance,
  DetectorType,
  OperatingPointKey,
  ScoredAuditdEvent,
  TriageMode,
  TriageResult,
} from '../core/types';

interface Props {
  availableLogs: string[];
  availableLegacyJson: string[];
  geminiConfigured: boolean;
}

interface BatchResponse {
  source_label: string;
  provenance: DataProvenance;
  detector: DetectorType;
  operating_point: OperatingPointKey;
  threshold_used: number;
  events: ScoredAuditdEvent[];
  stats: {
    total_events: number;
    flagged_count: number;
    normal_count: number;
    peak_score: number;
  };
}

export const BatchTriageView: React.FC<Props> = ({
  availableLogs,
  availableLegacyJson,
  geminiConfigured,
}) => {
  const [sourceType, setSourceType] = useState<'auditd' | 'synthetic' | 'upload'>(
    availableLogs.length > 0 ? 'auditd' : 'synthetic'
  );
  const [selectedFile, setSelectedFile] = useState(
    availableLogs[0] || availableLegacyJson[0] || ''
  );
  const [uploadedContent, setUploadedContent] = useState('');
  const [uploadedName, setUploadedName] = useState('');
  const [detector, setDetector] = useState<DetectorType>('eif');
  const [operatingPoint, setOperatingPoint] = useState<OperatingPointKey>('fpr_1pct');
  const [filterFlagged, setFilterFlagged] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<BatchResponse | null>(null);
  const [selectedIdx, setSelectedIdx] = useState<number>(0);
  const [triageState, setTriageState] = useState<{ loading: boolean; data?: TriageResult; error?: string }>({
    loading: false,
  });

  const runScore = async (override?: {
    sourceType?: 'auditd' | 'synthetic' | 'upload';
    selectedFile?: string;
    uploadedContent?: string;
    detector?: DetectorType;
    operatingPoint?: OperatingPointKey;
  }) => {
    setLoading(true);
    setError('');
    setTriageState({ loading: false });
    try {
      const resp = await fetch('/api/batch/score', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sourceType: override?.sourceType ?? sourceType,
          selectedFile: override?.selectedFile ?? selectedFile,
          uploadedContent: override?.uploadedContent ?? uploadedContent,
          detector: override?.detector ?? detector,
          operatingPoint: override?.operatingPoint ?? operatingPoint,
          maxEvents: 1000,
        }),
      });
      const json = await resp.json();
      if (!resp.ok) {
        setError(json.error || 'Batch scoring failed');
      } else {
        setResult(json as BatchResponse);
        const firstFlagged = (json.events as ScoredAuditdEvent[]).find((e) => e._flagged);
        setSelectedIdx(firstFlagged ? firstFlagged._index : 0);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Network error');
    } finally {
      setLoading(false);
    }
  };

  const handleFileUpload = (file: File | undefined) => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result || '');
      setUploadedName(file.name);
      setUploadedContent(text);
      setSourceType('upload');
      void runScore({ sourceType: 'upload', uploadedContent: text });
    };
    reader.readAsText(file);
  };

  const visibleEvents = useMemo(() => {
    if (!result) return [];
    const list = filterFlagged ? result.events.filter((e) => e._flagged) : result.events;
    return list.slice(0, 250);
  }, [result, filterFlagged]);

  const selectedEvent =
    result?.events.find((e) => e._index === selectedIdx) || visibleEvents[0] || null;

  const timelineGeometry = useMemo(() => {
    if (!result || result.events.length === 0) return null;
    const width = 760;
    const height = 148;
    const padL = 38;
    const padR = 14;
    const padT = 14;
    const padB = 22;
    const innerW = width - padL - padR;
    const innerH = height - padT - padB;
    const pts = result.events.slice(0, 400);
    const denom = Math.max(1, pts.length - 1);
    const coords = pts.map((ev, i) => ({
      x: padL + (i / denom) * innerW,
      y: padT + (1 - Math.min(1, Math.max(0, ev._active_score))) * innerH,
      ev,
    }));
    const pathD = coords.map((c, i) => `${i === 0 ? 'M' : 'L'}${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(' ');
    const threshY = padT + (1 - Math.min(1, Math.max(0, result.threshold_used))) * innerH;
    return { width, height, padL, padR, padT, padB, innerW, pathD, threshY, coords };
  }, [result]);

  const runTriage = async (mode: TriageMode) => {
    if (!selectedEvent || !result) return;
    setTriageState({ loading: true });
    try {
      const resp = await fetch('/api/triage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode,
          payload: {
            event_id: selectedEvent.event_id,
            timestamp: selectedEvent.timestamp,
            host: selectedEvent.host,
            pid: selectedEvent.pid,
            ppid: selectedEvent.ppid,
            uid: selectedEvent.uid,
            euid: selectedEvent.euid,
            session_id: selectedEvent.session_id,
            binary: selectedEvent.binary,
            parent_binary: selectedEvent.parent_binary,
            command_line: selectedEvent.command_line,
            cwd: selectedEvent.cwd,
            syscall: selectedEvent.syscall,
            detector: result.detector,
            anomaly_score: selectedEvent._active_score,
            threshold_used: result.threshold_used,
            top_feature_deviations: selectedEvent._top_deviations,
            sliding_window_commands: selectedEvent._sliding_window_commands,
          },
        }),
      });
      const json = await resp.json();
      if (!resp.ok) setTriageState({ loading: false, error: json.error || 'Triage error' });
      else setTriageState({ loading: false, data: json as TriageResult });
    } catch (err) {
      setTriageState({ loading: false, error: err instanceof Error ? err.message : 'Network error' });
    }
  };

  return (
    <div className="space-y-5">
      {/* Scoring Control Bar */}
      <div className="panel-surface p-4 flex flex-wrap items-end gap-3">
        <div>
          <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
            Source
          </label>
          <select
            value={sourceType}
            onChange={(e) => {
              const next = e.target.value as 'auditd' | 'synthetic' | 'upload';
              setSourceType(next);
              if (next === 'auditd' && availableLogs[0]) setSelectedFile(availableLogs[0]);
              if (next === 'synthetic' && availableLegacyJson[0]) setSelectedFile(availableLegacyJson[0]);
            }}
            className="text-xs bg-white border border-slate-300 px-2.5 py-2 text-slate-800"
          >
            <option value="auditd">Real Auditd (.log)</option>
            <option value="synthetic">Legacy Synthetic (Quarantined)</option>
            <option value="upload">Upload .log File</option>
          </select>
        </div>

        {sourceType !== 'upload' ? (
          <div>
            <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
              Dataset
            </label>
            <select
              value={selectedFile}
              onChange={(e) => setSelectedFile(e.target.value)}
              className="text-xs font-mono bg-white border border-slate-300 px-2.5 py-2 text-slate-800 min-w-[230px]"
            >
              {(sourceType === 'auditd' ? availableLogs : availableLegacyJson).map((f) => (
                <option key={f} value={f}>
                  {f}
                </option>
              ))}
              {sourceType === 'auditd' && availableLogs.length === 0 && (
                <option value="">No .log files in data/real/ yet</option>
              )}
            </select>
          </div>
        ) : (
          <label
            className="inline-flex items-center gap-2 text-xs font-medium border border-dashed border-slate-400 bg-slate-50 hover:bg-slate-100 px-3 py-2 cursor-pointer text-slate-700"
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              handleFileUpload(e.dataTransfer.files?.[0]);
            }}
          >
            <FileUp className="w-4 h-4" />
            {uploadedName || 'Drop or select raw audit.log'}
            <input
              type="file"
              accept=".log,.txt,.json"
              className="hidden"
              onChange={(e) => handleFileUpload(e.target.files?.[0])}
            />
          </label>
        )}

        <div>
          <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
            Detector
          </label>
          <select
            value={detector}
            onChange={(e) => setDetector(e.target.value as DetectorType)}
            className="text-xs bg-white border border-slate-300 px-2.5 py-2 text-slate-800"
          >
            <option value="eif">EIF (150 oblique trees)</option>
            <option value="iforest">iForest (150 trees)</option>
          </select>
        </div>

        <div>
          <label className="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
            Threshold (Held-Out Benign)
          </label>
          <select
            value={operatingPoint}
            onChange={(e) => setOperatingPoint(e.target.value as OperatingPointKey)}
            className="text-xs bg-white border border-slate-300 px-2.5 py-2 text-slate-800"
          >
            <option value="fpr_1pct">Calibrated 1.0% FPR</option>
            <option value="fpr_05pct">Calibrated 0.5% FPR</option>
            <option value="fpr_01pct">Calibrated 0.1% FPR</option>
            <option value="default_050">Default 0.50</option>
          </select>
        </div>

        <button
          onClick={() => runScore()}
          disabled={loading}
          className="bg-slate-900 hover:bg-slate-800 disabled:opacity-50 text-white text-xs font-semibold px-4 py-2 cursor-pointer"
        >
          {loading ? 'Scoring...' : 'Run Zero-Refit Scoring'}
        </button>

        <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 ml-auto cursor-pointer">
          <input
            type="checkbox"
            checked={filterFlagged}
            onChange={(e) => setFilterFlagged(e.target.checked)}
          />
          Flagged only
        </label>
      </div>

      {error && (
        <div className="border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs text-rose-800">
          {error}
        </div>
      )}

      {!result && !loading && (
        <div className="panel-surface p-10 text-center text-sm text-slate-500">
          Choose a Linux <code>auditd</code> log (or quarantined legacy synthetic dataset) and click{' '}
          <strong>Run Zero-Refit Scoring</strong> to compare iForest vs. EIF at calibrated low-FPR thresholds.
        </div>
      )}

      {result && (
        <>
          {/* Summary KPI Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="panel-surface p-3.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Provenance
              </div>
              <div
                className={`mt-1 text-lg font-bold ${
                  result.provenance === 'REAL_AUDITD' ? 'text-emerald-700' : 'text-amber-700'
                }`}
              >
                {result.provenance}
              </div>
              <div className="text-[11px] text-slate-500 truncate">{result.source_label}</div>
            </div>
            <div className="panel-surface p-3.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Scored Events
              </div>
              <div className="mt-1 text-2xl font-bold text-slate-900 tabular-nums">
                {result.stats.total_events}
              </div>
              <div className="text-[11px] text-slate-500">{result.detector.toUpperCase()} zero-refit</div>
            </div>
            <div className="panel-surface p-3.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Flagged Anomalies
              </div>
              <div className="mt-1 text-2xl font-bold text-rose-700 tabular-nums">
                {result.stats.flagged_count}
              </div>
              <div className="text-[11px] text-slate-500 font-mono tabular-nums">
                threshold={result.threshold_used.toFixed(4)}
              </div>
            </div>
            <div className="panel-surface p-3.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Peak Anomaly Score
              </div>
              <div className="mt-1 text-2xl font-bold text-slate-900 tabular-nums">
                {result.stats.peak_score.toFixed(4)}
              </div>
              <div className="text-[11px] text-slate-500">Normalized [0, 1]</div>
            </div>
          </div>

          {/* Interactive SVG Timeline */}
          {timelineGeometry && (
            <div className="panel-surface p-4">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-sm font-bold text-slate-900">
                  Anomaly Score Timeline ({result.detector.toUpperCase()})
                </h3>
                <span className="text-[11px] font-mono text-rose-700 tabular-nums">
                  Threshold line: {result.threshold_used.toFixed(3)} ({result.operating_point})
                </span>
              </div>
              <svg
                viewBox={`0 0 ${timelineGeometry.width} ${timelineGeometry.height}`}
                className="w-full h-36 overflow-visible"
              >
                <line
                  x1={timelineGeometry.padL}
                  x2={timelineGeometry.width - timelineGeometry.padR}
                  y1={timelineGeometry.threshY}
                  y2={timelineGeometry.threshY}
                  stroke="#be123c"
                  strokeDasharray="4 4"
                  strokeWidth="1.2"
                />
                <path
                  d={timelineGeometry.pathD}
                  fill="none"
                  stroke="#0f172a"
                  strokeWidth="1.4"
                />
                {timelineGeometry.coords.map((c) =>
                  c.ev._flagged ? (
                    <circle
                      key={c.ev._index}
                      cx={c.x}
                      cy={c.y}
                      r={selectedIdx === c.ev._index ? 4.5 : 2.8}
                      fill="#be123c"
                      className="cursor-pointer"
                      onClick={() => {
                        setSelectedIdx(c.ev._index);
                        setTriageState({ loading: false });
                      }}
                    />
                  ) : null
                )}
                <text x="6" y={timelineGeometry.padT + 4} className="fill-slate-500 text-[10px] font-mono">
                  1.0
                </text>
                <text
                  x="6"
                  y={timelineGeometry.height - timelineGeometry.padB}
                  className="fill-slate-500 text-[10px] font-mono"
                >
                  0.0
                </text>
              </svg>
            </div>
          )}

          {/* Split Table + Session Flow Inspector */}
          <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)] gap-5 items-start">
            <div className="panel-surface overflow-x-auto max-h-[460px] overflow-y-auto min-w-0">
              <table className="w-full text-left border-collapse">
                <thead className="sticky top-0 bg-slate-50 border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-3 py-2">#</th>
                    <th className="px-3 py-2">Binary / Command</th>
                    <th className="px-2 py-2 text-right">iForest</th>
                    <th className="px-2 py-2 text-right">EIF</th>
                    <th className="px-3 py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-xs">
                  {visibleEvents.map((ev) => {
                    const active = selectedEvent?._index === ev._index;
                    return (
                      <tr
                        key={ev._index}
                        onClick={() => {
                          setSelectedIdx(ev._index);
                          setTriageState({ loading: false });
                        }}
                        className={`cursor-pointer ${active ? 'bg-slate-100' : 'hover:bg-slate-50'}`}
                      >
                        <td className="px-3 py-2 font-mono text-slate-500 tabular-nums">{ev._index}</td>
                        <td className="px-3 py-2 max-w-[260px]">
                          <div className="font-mono font-semibold text-slate-900">
                            {ev.binary}{' '}
                            <span className="font-normal text-[10px] text-slate-500">
                              uid={ev.uid}→{ev.euid}
                            </span>
                          </div>
                          <div className="font-mono text-[11px] text-slate-600 truncate">
                            {ev.command_line}
                          </div>
                        </td>
                        <td className="px-2 py-2 text-right font-mono tabular-nums">
                          {ev._score_iforest.toFixed(3)}
                        </td>
                        <td className="px-2 py-2 text-right font-mono tabular-nums">
                          {ev._score_eif.toFixed(3)}
                        </td>
                        <td className="px-3 py-2">
                          {ev._flagged ? (
                            <span className="inline-flex items-center gap-1 text-[10px] font-semibold text-rose-700">
                              <AlertTriangle className="w-3 h-3" />
                              FLAG
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-[10px] font-medium text-emerald-700">
                              <ShieldCheck className="w-3 h-3" />
                              OK
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {selectedEvent && (
              <div className="panel-surface p-4 space-y-4 min-w-0">
                <div className="border-b border-slate-200 pb-3">
                  <div className="text-[11px] font-mono text-slate-500">
                    Event #{selectedEvent._index} · {selectedEvent.session_id} · PID {selectedEvent.pid}
                  </div>
                  <h3 className="text-base font-bold text-slate-900 mt-1">
                    {selectedEvent.parent_binary} → {selectedEvent.binary}
                  </h3>
                </div>

                {/* Visual 3-Command Sequence Flow */}
                <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">
                    3-Command Session Sequence Flow
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1.15fr)] gap-2">
                    {[0, 1].map((slot) => {
                      const prevIdx =
                        selectedEvent._sliding_window_commands.length - 2 + slot;
                      const cmd =
                        prevIdx >= 0 ? selectedEvent._sliding_window_commands[prevIdx] : null;
                      return (
                        <div key={slot} className="panel-muted p-2.5 min-w-0">
                          <div className="text-[10px] font-mono font-semibold text-slate-500">
                            T-{2 - slot}
                          </div>
                          <code className="text-[11px] text-slate-700 break-words block mt-1">
                            {cmd || '— (session start)'}
                          </code>
                        </div>
                      );
                    })}
                    <div
                      className={`p-2.5 min-w-0 border ${
                        selectedEvent._flagged
                          ? 'border-rose-300 bg-rose-50'
                          : 'border-emerald-300 bg-emerald-50'
                      }`}
                    >
                      <div className="flex items-center gap-1 text-[10px] font-mono font-semibold text-slate-800">
                        <ArrowRight className="w-3 h-3" />
                        T-0 (CURRENT)
                      </div>
                      <code className="text-[11px] text-slate-900 font-semibold break-words block mt-1">
                        {selectedEvent.command_line}
                      </code>
                    </div>
                  </div>
                </div>

                {/* Top Feature Z-Score Deviations */}
                <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">
                    Top Statistical Feature Deviations (Z-Score)
                  </div>
                  <div className="space-y-1.5">
                    {selectedEvent._top_deviations.map((d) => {
                      const pct = Math.min(100, Math.abs(d.z_score) * 16);
                      return (
                        <div key={d.feature} className="space-y-0.5">
                          <div className="flex justify-between text-[11px] font-mono">
                            <span className="text-slate-700">{d.feature}</span>
                            <span className="font-semibold text-slate-900 tabular-nums">
                              z={d.z_score >= 0 ? `+${d.z_score}` : d.z_score}
                            </span>
                          </div>
                          <div className="h-1.5 bg-slate-100">
                            <div
                              className={`h-full ${Math.abs(d.z_score) > 2.5 ? 'bg-rose-600' : 'bg-slate-600'}`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* On-Demand Triage */}
                <div className="border-t border-slate-200 pt-3 space-y-2">
                  <div className="flex items-center justify-between flex-wrap gap-2">
                    <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                      Run Hardened Triage
                    </span>
                    <div className="flex gap-1.5">
                      <button
                        onClick={() => runTriage('offline')}
                        className="text-[11px] border border-slate-300 bg-white hover:bg-slate-50 px-2 py-1 cursor-pointer"
                      >
                        Offline Rules
                      </button>
                      <button
                        onClick={() => runTriage('gemini-3.5-flash-lite')}
                        className="text-[11px] border border-slate-300 bg-white hover:bg-slate-50 px-2 py-1 cursor-pointer"
                      >
                        Flash-Lite{geminiConfigured ? '' : '*'}
                      </button>
                      <button
                        onClick={() => runTriage('gemini-helium')}
                        className="text-[11px] border border-slate-300 bg-white hover:bg-slate-50 px-2 py-1 cursor-pointer"
                      >
                        Helium{geminiConfigured ? '' : '*'}
                      </button>
                    </div>
                  </div>
                  {triageState.loading && (
                    <p className="text-xs text-slate-500">Triaging isolated telemetry...</p>
                  )}
                  {triageState.error && (
                    <div className="border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
                      {triageState.error}
                    </div>
                  )}
                  {triageState.data && (
                    <div className="panel-muted p-3 text-xs space-y-1.5">
                      <div className="flex items-center justify-between font-semibold">
                        <span className="text-slate-900">{triageState.data.verdict}</span>
                        <span className="font-mono text-slate-700">{triageState.data.mitre_id}</span>
                      </div>
                      <p className="text-slate-700">{triageState.data.summary}</p>
                      <div className="text-[10px] font-mono text-slate-500 flex justify-between pt-1 border-t border-slate-200">
                        <span>{triageState.data.engine_used}</span>
                        <span>
                          injection={String(triageState.data.prompt_injection_flagged)} · {triageState.data.latency_ms}ms
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
};
