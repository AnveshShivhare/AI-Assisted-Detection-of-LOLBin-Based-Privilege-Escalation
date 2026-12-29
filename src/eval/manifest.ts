import type { AuditEvent, Provenance } from '../core/types';

export type StepRole = 'recon' | 'stage' | 'exploit' | 'verify' | 'padding';

export type ScenarioCategory =
  | 'single'
  | 'chain'
  | 'padded_chain'
  | 'obfuscated'
  | 'recon_only'
  | 'prompt_injection';

export interface ManifestStep {
  role: StepRole;
  /** Unix seconds: just before the command ran, and once it and its children had settled. */
  start: number;
  end: number;
}

export interface Scenario {
  id: string;
  category: ScenarioCategory;
  tier: 1 | 2 | 3 | null;
  technique: string;
  binary: string;
  mitre_id: string;
  /** Audit session the scenario ran in. Events from any other session are never matched to it. */
  session_id: string;
  steps: ManifestStep[];
  /** For padded chains: how many harmless commands were inserted, and the chain without them. */
  padding_commands?: number;
  unpadded_scenario?: string;
  /** For prompt injection: text that must appear in a command for it to count as carrying one. */
  injection_marker?: string;
}

export interface EvaluationManifest {
  schema: 'lolbin_eval_manifest_v1';
  provenance: Provenance;
  /** PILOT = early partial capture. Its report is never marked ready to cite. */
  stage: 'FULL' | 'PILOT';
  attack_log: string;
  notes: string[];
  scenarios: Scenario[];
}

export const CATEGORY_LABEL: Record<ScenarioCategory, string> = {
  single: 'Tier 1: single command',
  chain: 'Tier 2: chained sequence',
  padded_chain: 'Tier 2: benign-padded chain',
  obfuscated: 'Tier 3: obfuscated',
  recon_only: 'Recon only (low signal)',
  prompt_injection: 'Prompt-injection suite',
};

export function parseManifest(text: string): EvaluationManifest {
  const manifest = JSON.parse(text) as EvaluationManifest;
  if (manifest.schema !== 'lolbin_eval_manifest_v1' || !Array.isArray(manifest.scenarios)) {
    throw new Error('Not a lolbin_eval_manifest_v1 file.');
  }
  for (const s of manifest.scenarios) {
    if (!(s.category in CATEGORY_LABEL) || !s.session_id || s.steps.length === 0) {
      throw new Error(`Scenario ${s.id} needs a known category, a session_id and steps.`);
    }
  }
  return manifest;
}

export interface LabelledEvent {
  /** Position in the scored attack log. */
  index: number;
  role: StepRole;
}

/** auditd truncates to milliseconds, so an event may appear to start just before its step. */
const CLOCK_SLACK = 0.002;

/** Joins already-scored events to a scenario by audit session and time. */
export function matchScenario(events: readonly AuditEvent[], scenario: Scenario): LabelledEvent[] {
  const first = scenario.steps[0].start - CLOCK_SLACK;
  const last = scenario.steps[scenario.steps.length - 1].end + CLOCK_SLACK;
  const matched: LabelledEvent[] = [];
  events.forEach((event, index) => {
    if (event.session_id !== scenario.session_id) return;
    if (event.epoch < first || event.epoch > last) return;
    const step = scenario.steps.findLast((s) => s.start - CLOCK_SLACK <= event.epoch);
    if (step) matched.push({ index, role: step.role });
  });
  return matched;
}
