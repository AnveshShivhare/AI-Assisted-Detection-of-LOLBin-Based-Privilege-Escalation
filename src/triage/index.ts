import type { SanitizedAnomalyPayload, TriageMode, TriageResult } from '../core/types';
import { runOfflineMitreTriage } from './offlineRules';
import { runGeminiTriage } from './geminiTriage';

export {
  detectPromptInjectionAttempt,
  FORBIDDEN_GROUND_TRUTH_KEYS,
  sanitizePayloadForTriage,
  validateTriageJson,
} from './schema';
export { runOfflineMitreTriage } from './offlineRules';
export { isGeminiConfigured, runGeminiTriage } from './geminiTriage';

export async function runSocTriage(
  payload: SanitizedAnomalyPayload,
  mode: TriageMode = 'offline'
): Promise<TriageResult> {
  if (mode === 'gemini-3.5-flash-lite' || mode === 'gemini-helium') {
    return runGeminiTriage(payload, mode);
  }
  return runOfflineMitreTriage(payload);
}
