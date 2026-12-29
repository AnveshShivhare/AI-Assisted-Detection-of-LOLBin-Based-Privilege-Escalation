import type { FrozenDetector } from './bundle';
import { countSensitivePaths, findExecCues, usesStagingPath, type ExecCue } from './cues';
import { WINDOW_FEATURES } from './features';
import {
  toSessionStep,
  type DetectorId,
  type FeatureDeviation,
  type ScoredEvent,
  type SessionStep,
} from './types';

/** A window measure this many benign standard deviations above normal is worth pointing out. */
const NOTABLE_Z = 2;

export interface WindowStep extends SessionStep {
  exec_cues: ExecCue[];
  sensitive_path: boolean;
  staging_path: boolean;
}

/** The window behind one score, for display. Nothing here feeds back into scoring. */
export interface WindowView {
  /** The commands the model really used, oldest first, ending with the scored one. */
  steps: WindowStep[];
  /** What the same model gives this command with nothing before it. */
  alone: Record<DetectorId, number>;
  /** Window measures far above benign activity, most unusual first. */
  pattern: FeatureDeviation[];
}

export function describeWindow(detector: FrozenDetector, scored: ScoredEvent): WindowView {
  const windowFeatures: readonly string[] = WINDOW_FEATURES;
  return {
    steps: scored.window.map((event) => ({
      ...toSessionStep(event),
      exec_cues: findExecCues(event.argv),
      sensitive_path: countSensitivePaths(event.command_line, event.file_paths) > 0,
      staging_path: usesStagingPath(event.command_line),
    })),
    alone: detector.scoreAlone(scored.event),
    pattern: detector
      .explain(scored, Infinity)
      .filter(
        (f) =>
          windowFeatures.includes(f.feature) &&
          (f.constant_in_training ? f.value > f.benign_mean : f.z_score >= NOTABLE_Z)
      ),
  };
}
