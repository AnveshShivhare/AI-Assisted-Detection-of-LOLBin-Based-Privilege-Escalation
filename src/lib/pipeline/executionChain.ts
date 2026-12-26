import type {
  ExecutionChainItem,
  ExecutionChainMode,
  ExecutionChainSummary,
  ScoredEvent,
} from './types';

/**
 * Extracts the multi-step execution chain surrounding targetIdx.
 * Modes:
 *  - 'window': Chronological stream window [t-2, t-1, t, t+1, t+2] (Springer 2026)
 *  - 'session': Chronological sequence within the exact same terminal/session (session_id)
 */
export function extractExecutionChain(
  scoredEvents: ScoredEvent[],
  targetIdx: number,
  mode: ExecutionChainMode = 'window',
  windowRadius = 2
): { items: ExecutionChainItem[]; summary: ExecutionChainSummary } {
  if (!scoredEvents.length || targetIdx < 0 || targetIdx >= scoredEvents.length) {
    return {
      items: [],
      summary: {
        length: 0,
        target_score: 0,
        score_delta: 0,
        min_score: 0,
        max_score: 0,
        has_priv_escalation: false,
        session_id: 'unknown',
        scores: [],
      },
    };
  }

  const targetEv = scoredEvents[targetIdx];
  const windowSpan = windowRadius * 2 + 1;
  const items: ExecutionChainItem[] = [];

  if (mode === 'session') {
    const targetSes = targetEv.session_id || 'default_sess';
    const sesEvents = scoredEvents.filter((e) => e.session_id === targetSes);
    const targetPos = Math.max(
      0,
      sesEvents.findIndex((e) => e._index === targetIdx)
    );

    let selectedSubset: ScoredEvent[];
    let subsetTargetPos: number;

    if (sesEvents.length <= windowSpan) {
      selectedSubset = sesEvents;
      subsetTargetPos = targetPos;
    } else {
      let sStart = Math.max(0, targetPos - windowRadius);
      let sEnd = sStart + windowSpan;
      if (sEnd > sesEvents.length) {
        sEnd = sesEvents.length;
        sStart = Math.max(0, sEnd - windowSpan);
      }
      selectedSubset = sesEvents.slice(sStart, sEnd);
      subsetTargetPos = targetPos - sStart;
    }

    selectedSubset.forEach((ev, i) => {
      items.push({
        index: ev._index,
        rel_pos: i - subsetTargetPos,
        is_target: ev._index === targetIdx,
        event: ev,
        session_step: i + 1,
        session_total: sesEvents.length,
      });
    });
  } else {
    const total = scoredEvents.length;
    let startIdx: number;
    let endIdx: number;

    if (total <= windowSpan) {
      startIdx = 0;
      endIdx = total;
    } else {
      startIdx = Math.max(0, targetIdx - windowRadius);
      endIdx = startIdx + windowSpan;
      if (endIdx > total) {
        endIdx = total;
        startIdx = Math.max(0, endIdx - windowSpan);
      }
    }

    for (let idx = startIdx; idx < endIdx; idx++) {
      items.push({
        index: idx,
        rel_pos: idx - targetIdx,
        is_target: idx === targetIdx,
        event: scoredEvents[idx],
        session_step: idx + 1,
        session_total: total,
      });
    }
  }

  const chainScores = items.map((it) => it.event._computed_score);
  const minSc = chainScores.length > 0 ? Math.min(...chainScores) : 0;
  const maxSc = chainScores.length > 0 ? Math.max(...chainScores) : 0;
  const targetSc = targetEv._computed_score;

  const uids = items.map((it) => String(it.event.uid ?? ''));
  const euids = items.map((it) => String(it.event.euid ?? ''));
  const hasPrivEscalation =
    euids.some((e) => e === '0') && uids.some((u) => u !== '0' && u !== '' && u !== 'none');

  return {
    items,
    summary: {
      length: items.length,
      target_score: targetSc,
      score_delta: targetSc - minSc,
      min_score: minSc,
      max_score: maxSc,
      has_priv_escalation: hasPrivEscalation,
      session_id: targetEv.session_id || 'unknown',
      scores: chainScores,
    },
  };
}
