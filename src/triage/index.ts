import type { TriageMode, TriageOutcome, TriagePayload } from '../core/types';
import { triageWithLlm } from './llm';
import { triageOffline } from './offline';

export { detectInjection } from './injection';
export { isLlmConfigured, llmModel, triageWithLlm } from './llm';
export { triageOffline } from './offline';
export { ATTACK_CATALOG, buildTriagePayload, PAYLOAD_KEYS } from './schema';

export async function triage(payload: TriagePayload, mode: TriageMode): Promise<TriageOutcome> {
  return mode === 'llm' ? triageWithLlm(payload) : triageOffline(payload);
}
