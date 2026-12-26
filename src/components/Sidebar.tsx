import React, { useState } from 'react';
import {
  Activity,
  BarChart3,
  Check,
  ChevronDown,
  ChevronRight,
  Cpu,
  Database,
  FileUp,
  Layers,
  ShieldCheck,
  Terminal,
  Upload,
  X,
} from 'lucide-react';
import type { BundleListItem } from '../lib/pipeline/types';

export type NavTab = 'Live Triage' | 'Academic Benchmarks' | 'System Architecture';
export type SourceCategory = 'synthetic' | 'auditd' | 'upload';
export type ProviderMode = 'offline' | 'openai' | 'groq';

const MAX_EVENT_OPTIONS = [50, 100, 250, 500, 1000, 5000];

const SAMPLE_AUDITD_SNIPPET = `type=SYSCALL msg=audit(1792752991.102:901): arch=c000003e syscall=59 success=yes exit=0 ppid=2100 pid=4101 auid=1000 uid=1000 gid=1000 euid=1000 ses=42 comm="whoami" exe="/usr/bin/whoami" key="process_exec"
type=EXECVE msg=audit(1792752991.102:901): argc=1 a0="whoami"
type=CWD msg=audit(1792752991.102:901): cwd="/home/ubuntu"
type=SYSCALL msg=audit(1792752993.410:902): arch=c000003e syscall=59 success=yes exit=0 ppid=2100 pid=4108 auid=1000 uid=1000 gid=1000 euid=0 ses=42 comm="sudo" exe="/usr/bin/sudo" key="process_exec"
type=EXECVE msg=audit(1792752993.410:902): argc=2 a0="sudo" a1="-l"
type=PATH msg=audit(1792752993.410:902): item=0 name="/etc/sudoers"
type=SYSCALL msg=audit(1792752996.889:903): arch=c000003e syscall=59 success=yes exit=0 ppid=4108 pid=4115 auid=1000 uid=1000 gid=1000 euid=0 ses=42 comm="find" exe="/usr/bin/find" key="process_exec"
type=EXECVE msg=audit(1792752996.889:903): argc=6 a0="sudo" a1="find" a2="." a3="-exec" a4="/bin/sh" a5="-quit"
type=PATH msg=audit(1792752996.889:903): item=0 name="/etc/sudoers"`;

interface SidebarProps {
  navChoice: NavTab;
  onNavChange: (tab: NavTab) => void;
  sourceCategory: SourceCategory;
  onSourceCategoryChange: (cat: SourceCategory) => void;
  availableLogs: string[];
  availableJson: string[];
  availableBundles: BundleListItem[];
  activeBundle: string;
  onActiveBundleChange: (name: string) => void;
  selectedFile: string;
  onSelectedFileChange: (file: string) => void;
  uploadedFileName: string;
  onUploadFile: (name: string, content: string) => void;
  decisionThreshold: number;
  onDecisionThresholdChange: (val: number) => void;
  maxEvents: number;
  onMaxEventsChange: (val: number) => void;
  providerMode: ProviderMode;
  onProviderModeChange: (mode: ProviderMode) => void;
  serverLlmProviders: { openai: boolean; groq: boolean; anthropic: boolean };
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const KestrelLogoMark: React.FC = () => (
  <svg
    viewBox="0 0 28 28"
    className="h-7 w-7 shrink-0"
    fill="none"
    aria-hidden="true"
  >
    <rect width="28" height="28" rx="8" fill="#134E4A" fillOpacity="0.45" />
    <rect
      x="0.5"
      y="0.5"
      width="27"
      height="27"
      rx="7.5"
      stroke="#2DD4BF"
      strokeOpacity="0.45"
    />
    <path
      d="M7.5 18.5L14 7.5L20.5 18.5L14 15.6L7.5 18.5Z"
      fill="#2DD4BF"
      fillOpacity="0.92"
    />
    <path
      d="M14 15.6L14 21"
      stroke="#99F6E4"
      strokeWidth="1.5"
      strokeLinecap="round"
    />
  </svg>
);

export const Sidebar: React.FC<SidebarProps> = ({
  navChoice,
  onNavChange,
  sourceCategory,
  onSourceCategoryChange,
  availableLogs,
  availableJson,
  availableBundles,
  activeBundle,
  onActiveBundleChange,
  selectedFile,
  onSelectedFileChange,
  uploadedFileName,
  onUploadFile,
  decisionThreshold,
  onDecisionThresholdChange,
  maxEvents,
  onMaxEventsChange,
  providerMode,
  onProviderModeChange,
  serverLlmProviders,
  mobileOpen,
  onCloseMobile,
}) => {
  const [explainerExpanded, setExplainerExpanded] = useState(false);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      onUploadFile(file.name, text);
    };
    reader.readAsText(file);
  };

  const maxEventsIdx = Math.max(0, MAX_EVENT_OPTIONS.indexOf(maxEvents));

  const sidebarContent = (
    <aside
      aria-label="Kestrel EDR Workspace Controls"
      className="flex h-full w-[284px] flex-col border-r border-white/[0.08] bg-[#0D131F] text-slate-200"
    >
      {/* Brand Lockup */}
      <div className="flex items-center justify-between border-b border-white/[0.07] px-5 py-4">
        <div className="flex items-center gap-2.5">
          <KestrelLogoMark />
          <div className="leading-tight">
            <p className="font-semibold tracking-tight text-slate-50 text-[15px]">
              Kestrel EDR
            </p>
            <p className="text-[11px] text-slate-400">Linux Threat Console</p>
          </div>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation"
          className="rounded-md p-1.5 text-slate-400 hover:bg-white/[0.06] hover:text-slate-100 lg:hidden"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Scrollable Control Rail */}
      <div className="flex-1 space-y-6 overflow-y-auto px-4 py-5">
        {/* Workspace Navigation */}
        <div>
          <p className="mb-2 px-2 text-[11px] font-medium text-slate-400">
            Workspace
          </p>
          <nav aria-label="Primary Views" className="space-y-1">
            {(
              [
                { id: 'Live Triage', icon: Activity, desc: 'Stream & 3-cmd flow' },
                { id: 'Academic Benchmarks', icon: BarChart3, desc: 'Tier & ablation suite' },
                { id: 'System Architecture', icon: Layers, desc: 'Pipeline & audit' },
              ] as const
            ).map(({ id, icon: Icon, desc }) => {
              const active = navChoice === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => {
                    onNavChange(id);
                    onCloseMobile();
                  }}
                  aria-current={active ? 'page' : undefined}
                  className={`group flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left transition-all duration-150 ${
                    active
                      ? 'bg-teal-400/12 text-teal-200 ring-1 ring-teal-400/30'
                      : 'text-slate-300 hover:bg-white/[0.04] hover:text-slate-100'
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 shrink-0 transition-colors ${
                      active ? 'text-teal-300' : 'text-slate-500 group-hover:text-slate-300'
                    }`}
                  />
                  <div className="min-w-0">
                    <div className="truncate text-[13px] font-medium leading-tight">
                      {id}
                    </div>
                    <div
                      className={`truncate text-[10px] leading-tight mt-0.5 ${
                        active ? 'text-teal-300/75' : 'text-slate-500'
                      }`}
                    >
                      {desc}
                    </div>
                  </div>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="h-px bg-white/[0.06]" />

        {/* Telemetry Source Selector */}
        <div className="space-y-3 px-1">
          <div className="flex items-center gap-2 text-[11px] font-medium text-slate-400">
            <Database className="h-3.5 w-3.5 text-slate-500" />
            <span>Telemetry Source</span>
          </div>

          <div className="space-y-1.5" role="radiogroup" aria-label="Telemetry Source Category">
            {(
              [
                {
                  value: 'auditd',
                  label: 'Real Linux Auditd',
                  hint: 'VM .log captures',
                  icon: Terminal,
                },
                {
                  value: 'upload',
                  label: 'Upload Telemetry',
                  hint: 'Raw .log or .json',
                  icon: Upload,
                },
                {
                  value: 'synthetic',
                  label: 'Synthetic Reference',
                  hint: 'Quarantined suite',
                  icon: ShieldCheck,
                },
              ] as const
            ).map((opt) => {
              const selected = sourceCategory === opt.value;
              const Icon = opt.icon;
              return (
                <button
                  key={opt.value}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  onClick={() => onSourceCategoryChange(opt.value)}
                  className={`flex w-full items-center justify-between rounded-lg border px-3 py-2 text-left transition-all duration-150 ${
                    selected
                      ? 'border-teal-400/35 bg-teal-400/[0.08] text-slate-100'
                      : 'border-white/[0.06] bg-white/[0.02] text-slate-400 hover:border-white/[0.12] hover:text-slate-200'
                  }`}
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <Icon
                      className={`h-3.5 w-3.5 shrink-0 ${
                        selected ? 'text-teal-300' : 'text-slate-500'
                      }`}
                    />
                    <span className="min-w-0">
                      <span className="block truncate text-xs font-medium leading-tight">
                        {opt.label}
                      </span>
                      <span className="block truncate text-[10px] text-slate-500 leading-tight mt-0.5">
                        {opt.hint}
                      </span>
                    </span>
                  </span>
                  {selected && <Check className="h-3.5 w-3.5 shrink-0 text-teal-300" />}
                </button>
              );
            })}
          </div>

          {sourceCategory === 'synthetic' && (
            <div className="pt-1">
              <label
                htmlFor="synthetic-file-select"
                className="mb-1.5 block text-[11px] text-slate-400"
              >
                Reference Dataset
              </label>
              {availableJson.length > 0 ? (
                <select
                  id="synthetic-file-select"
                  value={selectedFile}
                  onChange={(e) => onSelectedFileChange(e.target.value)}
                  className="w-full rounded-lg border border-white/[0.1] bg-[#090E17] px-2.5 py-2 font-mono text-[11px] text-slate-200 focus:border-teal-400/50 focus:outline-none"
                >
                  {availableJson.map((f) => (
                    <option key={f} value={f} className="bg-[#0D131F] text-slate-100">
                      {f}
                    </option>
                  ))}
                </select>
              ) : (
                <p className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-2 text-[11px] text-rose-200">
                  No .json files found in data/.
                </p>
              )}
            </div>
          )}

          {sourceCategory === 'auditd' && (
            <div className="pt-1">
              <label
                htmlFor="auditd-file-select"
                className="mb-1.5 block text-[11px] text-slate-400"
              >
                Captured Auditd Log
              </label>
              {availableLogs.length > 0 ? (
                <select
                  id="auditd-file-select"
                  value={selectedFile}
                  onChange={(e) => onSelectedFileChange(e.target.value)}
                  className="w-full rounded-lg border border-white/[0.1] bg-[#090E17] px-2.5 py-2 font-mono text-[11px] text-slate-200 focus:border-teal-400/50 focus:outline-none"
                >
                  {availableLogs.map((f) => (
                    <option key={f} value={f} className="bg-[#0D131F] text-slate-100">
                      {f}
                    </option>
                  ))}
                </select>
              ) : (
                <div className="rounded-lg border border-amber-400/25 bg-amber-500/[0.07] p-2.5 text-[11px] leading-relaxed text-amber-200/90">
                  No <code className="font-mono">.log</code> captures found in{' '}
                  <code className="font-mono">data/real/</code> yet. Run the Ubuntu VM capture kit
                  or upload a file directly.
                </div>
              )}
            </div>
          )}

          {sourceCategory === 'upload' && (
            <div className="space-y-2 pt-1">
              <label
                htmlFor="custom-log-upload"
                className="flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed border-white/[0.18] bg-[#090E17] px-3 py-3.5 text-center transition hover:border-teal-400/50 hover:bg-teal-400/[0.04]"
              >
                <FileUp className="mb-1.5 h-4 w-4 text-teal-300" />
                <span className="max-w-full truncate text-xs font-medium text-slate-200">
                  {uploadedFileName || 'Drop or choose .log / .json'}
                </span>
                <span className="mt-0.5 font-mono text-[10px] text-slate-500">
                  ausearch --raw &gt; capture.log
                </span>
                <input
                  id="custom-log-upload"
                  type="file"
                  accept=".log,.txt,.json"
                  onChange={handleFileChange}
                  className="sr-only"
                />
              </label>
              <button
                type="button"
                onClick={() => onUploadFile('sample-auditd-privesc.log', SAMPLE_AUDITD_SNIPPET)}
                className="w-full rounded-lg border border-white/[0.1] bg-white/[0.04] px-2.5 py-2 text-xs font-medium text-slate-200 transition hover:border-teal-400/40 hover:bg-teal-400/10 hover:text-teal-200"
              >
                Load Sample Auditd Trace
              </button>
            </div>
          )}
        </div>

        <div className="h-px bg-white/[0.06]" />

        {/* Model Bundle & Scoring Controls */}
        <div className="space-y-4 px-1">
          <div className="space-y-1.5">
            <label htmlFor="bundle-select" className="block text-[11px] font-medium text-slate-400">
              Frozen Model Bundle
            </label>
            {availableBundles.length > 0 ? (
              <select
                id="bundle-select"
                aria-label="Select frozen model bundle"
                value={activeBundle}
                onChange={(e) => onActiveBundleChange(e.target.value)}
                className="w-full rounded-lg border border-white/[0.1] bg-[#090E17] px-2.5 py-2 font-mono text-[11px] text-slate-200 focus:border-teal-400/50 focus:outline-none"
              >
                {availableBundles.map((b) => (
                  <option key={b.name} value={b.name} className="bg-[#0D131F] text-slate-100">
                    {b.name} · {b.provenance}
                  </option>
                ))}
              </select>
            ) : (
              <p className="text-[11px] text-slate-500">Loading model bundle…</p>
            )}
          </div>

          <div>
            <div className="mb-2 flex items-center justify-between text-xs">
              <label htmlFor="threshold-slider" className="text-slate-300">
                Decision Threshold
              </label>
              <span className="font-mono text-[11px] font-semibold tabular-nums text-teal-300">
                {decisionThreshold.toFixed(2)}
              </span>
            </div>
            <input
              id="threshold-slider"
              type="range"
              min={0.1}
              max={0.9}
              step={0.05}
              value={decisionThreshold}
              onChange={(e) => onDecisionThresholdChange(parseFloat(e.target.value))}
              className="kestrel-slider w-full"
            />
            <div className="mt-1 flex justify-between font-mono text-[10px] tabular-nums text-slate-500">
              <span>0.10</span>
              <span>0.50</span>
              <span>0.90</span>
            </div>
          </div>

          <div>
            <div className="mb-2 flex items-center justify-between text-xs">
              <label htmlFor="max-events-slider" className="text-slate-300">
                Stream Limit
              </label>
              <span className="font-mono text-[11px] font-semibold tabular-nums text-slate-200">
                {maxEvents.toLocaleString()}
              </span>
            </div>
            <input
              id="max-events-slider"
              type="range"
              min={0}
              max={MAX_EVENT_OPTIONS.length - 1}
              step={1}
              value={maxEventsIdx}
              onChange={(e) =>
                onMaxEventsChange(MAX_EVENT_OPTIONS[parseInt(e.target.value, 10)] ?? 5000)
              }
              className="kestrel-slider w-full"
            />
            <div className="mt-1 flex justify-between font-mono text-[10px] tabular-nums text-slate-500">
              <span>50</span>
              <span>500</span>
              <span>5,000</span>
            </div>
          </div>
        </div>
      </div>

      {/* Pinned Footer Attribution Engine Selector */}
      <div className="border-t border-white/[0.07] p-4">
        <div className="rounded-xl border border-white/[0.08] bg-white/[0.025]">
          <button
            type="button"
            aria-expanded={explainerExpanded}
            onClick={() => setExplainerExpanded((prev) => !prev)}
            className="flex w-full items-center justify-between px-3 py-2.5 text-left text-xs font-medium text-slate-200 transition hover:text-white"
          >
            <span className="flex items-center gap-2">
              <Cpu className="h-3.5 w-3.5 text-teal-300" />
              Attribution Engine
            </span>
            {explainerExpanded ? (
              <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
            )}
          </button>

          {explainerExpanded && (
            <div className="space-y-2 border-t border-white/[0.06] px-3 py-2.5">
              <label
                htmlFor="provider-mode-select"
                className="block text-[11px] text-slate-400"
              >
                Provider Mode
              </label>
              <select
                id="provider-mode-select"
                value={providerMode}
                onChange={(e) => onProviderModeChange(e.target.value as ProviderMode)}
                className="w-full rounded-lg border border-white/[0.1] bg-[#090E17] px-2.5 py-1.5 text-[11px] text-slate-200 focus:border-teal-400/50 focus:outline-none"
              >
                <option value="offline" className="bg-[#0D131F]">
                  Offline Deterministic Heuristics
                </option>
                <option value="openai" className="bg-[#0D131F]">
                  OpenAI API {serverLlmProviders.openai ? '(Ready)' : '(Offline Fallback)'}
                </option>
                <option value="groq" className="bg-[#0D131F]">
                  Groq API {serverLlmProviders.groq ? '(Ready)' : '(Offline Fallback)'}
                </option>
              </select>
              <p className="text-[10px] leading-relaxed text-slate-500">
                Ground-truth labels are stripped before attribution. API keys stay server-side.
              </p>
            </div>
          )}
        </div>
      </div>
    </aside>
  );

  return (
    <>
      <div className="hidden lg:sticky lg:top-0 lg:block lg:h-screen lg:shrink-0">
        {sidebarContent}
      </div>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/65 backdrop-blur-xs"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 h-full">{sidebarContent}</div>
        </div>
      )}
    </>
  );
};
