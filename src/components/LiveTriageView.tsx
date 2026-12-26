import React, { useMemo, useRef, useState } from 'react';
import {
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import type { ScoredEvent, SOCExplanation } from '../lib/pipeline/types';
import { AnomalyTimelineChart } from './AnomalyTimelineChart';
import { ExecutionChainPanel } from './ExecutionChainPanel';
import { AnomalyDossierCard } from './AnomalyDossierCard';

type StatusFilter = 'all' | 'flagged' | 'normal';

interface LiveTriageViewProps {
  scoredEvents: ScoredEvent[];
  stats: {
    total_events: number;
    flagged_count: number;
    normal_count: number;
    peak_score: number;
    highest_anomaly_index: number;
  };
  decisionThreshold: number;
  windowSize: number;
  selectedEventIdx: number;
  onSelectEventIdx: (idx: number) => void;
  explanation: SOCExplanation | null;
  explaining: boolean;
}

const PAGE_SIZE = 50;

export const LiveTriageView: React.FC<LiveTriageViewProps> = ({
  scoredEvents,
  stats,
  decisionThreshold,
  windowSize,
  selectedEventIdx,
  onSelectEventIdx,
  explanation,
  explaining,
}) => {
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [selectedProcesses, setSelectedProcesses] = useState<string[]>([]);
  const [procDropdownOpen, setProcDropdownOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [page, setPage] = useState(0);
  const sequenceRef = useRef<HTMLDivElement | null>(null);

  const distinctProcesses = useMemo(() => {
    const set = new Set<string>();
    for (const ev of scoredEvents) {
      set.add(ev.process_name || 'unknown');
    }
    return Array.from(set).sort();
  }, [scoredEvents]);

  const filteredEvents = useMemo(() => {
    let list = scoredEvents;
    if (statusFilter === 'flagged') {
      list = list.filter((e) => e._flagged);
    } else if (statusFilter === 'normal') {
      list = list.filter((e) => !e._flagged);
    }
    if (selectedProcesses.length > 0) {
      const allowed = new Set(selectedProcesses);
      list = list.filter((e) => allowed.has(e.process_name || 'unknown'));
    }
    if (searchQuery.trim()) {
      const q = searchQuery.trim().toLowerCase();
      list = list.filter(
        (e) =>
          (e.command_line || '').toLowerCase().includes(q) ||
          (e.process_name || '').toLowerCase().includes(q)
      );
    }
    return list;
  }, [scoredEvents, statusFilter, selectedProcesses, searchQuery]);

  const totalPages = Math.max(1, Math.ceil(filteredEvents.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages - 1);
  const pageEvents = filteredEvents.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE);

  const detectionPct =
    stats.total_events > 0 ? (stats.flagged_count / stats.total_events) * 100 : 0;
  const benignPct =
    stats.total_events > 0 ? (stats.normal_count / stats.total_events) * 100 : 100;

  const safeSelectedIdx =
    selectedEventIdx >= 0 && selectedEventIdx < scoredEvents.length ? selectedEventIdx : 0;
  const selectedEvent = scoredEvents[safeSelectedIdx];

  const toggleProcess = (proc: string) => {
    setPage(0);
    setSelectedProcesses((prev) =>
      prev.includes(proc) ? prev.filter((p) => p !== proc) : [...prev, proc]
    );
  };

  const inspectFromTable = (idx: number) => {
    onSelectEventIdx(idx);
    sequenceRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  return (
    <div className="space-y-6">
      {/* 1. KPI Summary Rail */}
      <section
        aria-label="Telemetry Detection Summary"
        className="kestrel-surface overflow-hidden rounded-2xl"
      >
        <div className="grid grid-cols-1 divide-y divide-white/[0.06] sm:grid-cols-2 sm:divide-y-0 xl:grid-cols-4 xl:divide-x xl:divide-white/[0.06]">
          <div className="px-6 py-5">
            <p className="text-xs font-medium text-slate-400">Ingested Events</p>
            <p className="mt-1.5 font-mono text-3xl font-bold tabular-nums tracking-tight text-slate-50">
              {stats.total_events.toLocaleString()}
            </p>
            <p className="mt-1 text-xs text-slate-500">Sliding window N={windowSize}</p>
          </div>

          <div className="px-6 py-5 sm:border-l sm:border-white/[0.06] xl:border-l-0">
            <p className="text-xs font-medium text-slate-400">Flagged Anomalies</p>
            <p className="mt-1.5 font-mono text-3xl font-bold tabular-nums tracking-tight text-slate-50">
              {stats.flagged_count.toLocaleString()}
            </p>
            <p
              className={`mt-1 text-xs font-medium tabular-nums ${
                stats.flagged_count > 0 ? 'text-rose-400' : 'text-emerald-400'
              }`}
            >
              {detectionPct.toFixed(1)}% above {decisionThreshold.toFixed(2)}
            </p>
          </div>

          <div className="px-6 py-5 sm:border-t sm:border-white/[0.06] xl:border-t-0">
            <p className="text-xs font-medium text-slate-400">Nominal Baseline</p>
            <p className="mt-1.5 font-mono text-3xl font-bold tabular-nums tracking-tight text-slate-50">
              {stats.normal_count.toLocaleString()}
            </p>
            <p className="mt-1 text-xs font-medium tabular-nums text-emerald-400">
              {benignPct.toFixed(1)}% within baseline
            </p>
          </div>

          <div className="px-6 py-5 sm:border-t sm:border-l sm:border-white/[0.06] xl:border-t-0 xl:border-l-0">
            <p className="text-xs font-medium text-slate-400">Peak Anomaly Score</p>
            <p className="mt-1.5 font-mono text-3xl font-bold tabular-nums tracking-tight text-slate-50">
              {stats.peak_score.toFixed(4)}
            </p>
            <p
              className={`mt-1 text-xs font-medium ${
                stats.peak_score >= decisionThreshold ? 'text-rose-400' : 'text-emerald-400'
              }`}
            >
              {stats.peak_score >= decisionThreshold
                ? `Peak at #${stats.highest_anomaly_index}`
                : 'No alerts triggered'}
            </p>
          </div>
        </div>

        <div
          className="flex h-1.5 w-full bg-white/[0.05]"
          role="img"
          aria-label={`${benignPct.toFixed(1)}% nominal, ${detectionPct.toFixed(1)}% flagged`}
        >
          <div
            className="h-full bg-teal-400/90 transition-all duration-300"
            style={{ width: `${benignPct}%` }}
          />
          <div
            className="h-full bg-rose-500 transition-all duration-300"
            style={{ width: `${detectionPct}%` }}
          />
        </div>
      </section>

      {/* 2. Interactive Anomaly Timeline */}
      <AnomalyTimelineChart
        scoredEvents={scoredEvents}
        selectedEventIdx={safeSelectedIdx}
        decisionThreshold={decisionThreshold}
        windowSize={windowSize}
        onSelectEventIdx={onSelectEventIdx}
      />

      {/* 3. Hero Visual 3-Command Sequence Flow */}
      {selectedEvent && (
        <div ref={sequenceRef} className="scroll-mt-20 space-y-6">
          <ExecutionChainPanel
            scoredEvents={scoredEvents}
            selectedEventIdx={safeSelectedIdx}
            highestAnomalyIdx={stats.highest_anomaly_index}
            decisionThreshold={decisionThreshold}
            windowSize={windowSize}
            onInspectEvent={onSelectEventIdx}
          />

          {/* 4. Behavioral Deviations & SOC Attribution */}
          <AnomalyDossierCard
            event={selectedEvent}
            explanation={explanation}
            explaining={explaining}
          />
        </div>
      )}

      {/* 5. Filterable Telemetry Stream Explorer */}
      <section
        aria-label="Telemetry Stream Explorer"
        className="kestrel-surface rounded-2xl p-5 sm:p-6"
      >
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold tracking-tight text-slate-50">
              Telemetry Stream Explorer
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Click any row to load its {windowSize}-command sequence window above.
            </p>
          </div>
          <span className="font-mono text-xs tabular-nums text-slate-400">
            {filteredEvents.length.toLocaleString()} / {scoredEvents.length.toLocaleString()} events
          </span>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 lg:grid-cols-12">
          <div className="lg:col-span-4">
            <span className="mb-1 block text-[11px] font-medium text-slate-400">
              Status filter
            </span>
            <div
              role="group"
              aria-label="Filter by Anomaly Status"
              className="grid grid-cols-3 rounded-xl bg-[#090E17] p-1 ring-1 ring-white/[0.07]"
            >
              {(
                [
                  { id: 'all', label: 'All Events' },
                  { id: 'flagged', label: 'Flagged Only' },
                  { id: 'normal', label: 'Normal Only' },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  aria-pressed={statusFilter === opt.id}
                  onClick={() => {
                    setStatusFilter(opt.id);
                    setPage(0);
                  }}
                  className={`rounded-lg px-2 py-1.5 text-xs font-medium transition whitespace-nowrap ${
                    statusFilter === opt.id
                      ? 'bg-[#172235] text-teal-200 ring-1 ring-white/[0.08]'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          <div className="relative lg:col-span-3">
            <span className="mb-1 block text-[11px] font-medium text-slate-400">
              Process filter
            </span>
            <button
              type="button"
              aria-expanded={procDropdownOpen}
              onClick={() => setProcDropdownOpen((p) => !p)}
              className="flex w-full items-center justify-between rounded-lg border border-white/[0.1] bg-[#090E17] px-3 py-2 text-left text-xs text-slate-200 hover:border-white/[0.2]"
            >
              <span className="truncate">
                {selectedProcesses.length === 0
                  ? 'All processes'
                  : `${selectedProcesses.length} selected (${selectedProcesses.slice(0, 2).join(', ')}${selectedProcesses.length > 2 ? '...' : ''})`}
              </span>
              {selectedProcesses.length > 0 && (
                <span
                  role="button"
                  tabIndex={0}
                  aria-label="Clear process filter"
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelectedProcesses([]);
                    setPage(0);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.stopPropagation();
                      setSelectedProcesses([]);
                      setPage(0);
                    }
                  }}
                  className="ml-1 rounded p-0.5 text-slate-400 hover:bg-white/[0.08] hover:text-white"
                >
                  <X className="h-3.5 w-3.5" />
                </span>
              )}
            </button>

            {procDropdownOpen && (
              <div className="absolute right-0 left-0 z-30 mt-1 max-h-56 overflow-y-auto rounded-xl border border-white/[0.12] bg-[#0D131F] p-1.5 shadow-2xl">
                {distinctProcesses.map((proc) => {
                  const checked = selectedProcesses.includes(proc);
                  return (
                    <label
                      key={proc}
                      className="flex cursor-pointer items-center gap-2 rounded-lg px-2 py-1.5 text-xs font-mono text-slate-200 hover:bg-white/[0.05]"
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleProcess(proc)}
                        className="h-3.5 w-3.5 accent-teal-400"
                      />
                      <span className="truncate">{proc}</span>
                    </label>
                  );
                })}
              </div>
            )}
          </div>

          <div className="lg:col-span-5">
            <label
              htmlFor="cmdline-search-input"
              className="mb-1 block text-[11px] font-medium text-slate-400"
            >
              Search command lines
            </label>
            <div className="relative">
              <Search className="pointer-events-none absolute top-2.5 left-3 h-3.5 w-3.5 text-slate-500" />
              <input
                id="cmdline-search-input"
                type="text"
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setPage(0);
                }}
                placeholder="e.g. sudo, find, python, tar, awk..."
                className="w-full rounded-lg border border-white/[0.1] bg-[#090E17] py-2 pr-3 pl-9 text-xs text-slate-100 placeholder:text-slate-500 focus:border-teal-400/50 focus:outline-none"
              />
            </div>
          </div>
        </div>

        {pageEvents.length > 0 ? (
          <div className="mt-4 overflow-hidden rounded-xl border border-white/[0.08]">
            <div className="max-h-96 overflow-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="sticky top-0 z-10 border-b border-white/[0.08] bg-[#0B111D] text-[11px] font-medium text-slate-400">
                  <tr>
                    <th className="px-3.5 py-2.5">Event</th>
                    <th className="px-3.5 py-2.5">Status</th>
                    <th className="px-3.5 py-2.5 text-right">Score</th>
                    <th className="px-3.5 py-2.5">Process</th>
                    <th className="px-3.5 py-2.5">Command Line</th>
                    <th className="px-3.5 py-2.5">User / EUID</th>
                    <th className="px-3.5 py-2.5">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.05]">
                  {pageEvents.map((ev) => {
                    const isSelected = ev._index === safeSelectedIdx;
                    const tsShort = ev.timestamp.includes('T')
                      ? ev.timestamp.split('T')[1].replace('+00:00', 'Z').slice(0, 8)
                      : ev.timestamp;
                    const scorePct = Math.min(100, Math.max(0, Math.round(ev._computed_score * 100)));
                    const thresholdPct = Math.min(100, Math.max(0, Math.round(decisionThreshold * 100)));

                    return (
                      <tr
                        key={`${ev._index}-${ev.event_id}`}
                        onClick={() => inspectFromTable(ev._index)}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-teal-400/[0.1]'
                            : ev._flagged
                              ? 'bg-rose-500/[0.04] hover:bg-rose-500/[0.08]'
                              : 'hover:bg-white/[0.03]'
                        }`}
                      >
                        <td className="whitespace-nowrap px-3.5 py-2.5 font-mono font-medium text-slate-200">
                          #{ev._index}
                        </td>
                        <td className="whitespace-nowrap px-3.5 py-2.5">
                          {ev._flagged ? (
                            <span className="inline-flex items-center gap-1 font-medium text-rose-400">
                              <ShieldAlert className="h-3.5 w-3.5" />
                              Anomalous
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-emerald-400">
                              <CheckCircle2 className="h-3.5 w-3.5" />
                              Normal
                            </span>
                          )}
                        </td>
                        <td className="w-36 px-3.5 py-2.5">
                          <div className="flex items-center justify-end gap-2">
                            <span className="font-mono font-semibold tabular-nums text-slate-100">
                              {ev._computed_score.toFixed(4)}
                            </span>
                            <div className="relative h-1.5 w-14 shrink-0 overflow-hidden rounded-full bg-white/[0.1]">
                              <div
                                className={`h-full rounded-full ${
                                  ev._flagged ? 'bg-rose-500' : 'bg-teal-400'
                                }`}
                                style={{ width: `${scorePct}%` }}
                              />
                              <span
                                className="absolute top-0 bottom-0 w-px bg-white/80"
                                style={{ left: `${thresholdPct}%` }}
                              />
                            </div>
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3.5 py-2.5 font-mono font-medium text-slate-100">
                          {ev.process_name}
                        </td>
                        <td
                          className="max-w-[320px] truncate px-3.5 py-2.5 font-mono text-slate-300"
                          title={ev.command_line}
                        >
                          {ev.command_line}
                        </td>
                        <td className="whitespace-nowrap px-3.5 py-2.5 font-mono tabular-nums text-slate-400">
                          {ev.user} ({ev.euid})
                        </td>
                        <td className="whitespace-nowrap px-3.5 py-2.5 font-mono tabular-nums text-slate-400">
                          {tsShort}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {totalPages > 1 && (
              <div className="flex items-center justify-between border-t border-white/[0.06] bg-[#0B111D] px-3.5 py-2.5 text-xs text-slate-400">
                <span className="tabular-nums">
                  Page <strong className="font-semibold text-slate-100">{safePage + 1}</strong> of{' '}
                  <strong className="font-semibold text-slate-100">{totalPages}</strong>
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={safePage === 0}
                    onClick={() => setPage((p) => Math.max(0, p - 1))}
                    className="inline-flex items-center gap-1 rounded-lg border border-white/[0.1] bg-white/[0.03] px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-white/[0.07] disabled:opacity-35"
                  >
                    <ChevronLeft className="h-3.5 w-3.5" />
                    Prev
                  </button>
                  <button
                    type="button"
                    disabled={safePage >= totalPages - 1}
                    onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                    className="inline-flex items-center gap-1 rounded-lg border border-white/[0.1] bg-white/[0.03] px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-white/[0.07] disabled:opacity-35"
                  >
                    Next
                    <ChevronRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="kestrel-inset mt-4 rounded-xl px-4 py-6 text-center text-xs text-slate-400">
            No events match the active filters.
          </div>
        )}
      </section>
    </div>
  );
};
