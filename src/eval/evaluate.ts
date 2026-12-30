import crypto from 'node:crypto';
import { findEmbeddedLabels } from '../core/auditd';
import {
  DETECTORS,
  PRIMARY_VARIANT,
  splitBenign,
  summarizeScores,
  VARIANTS,
  type FrozenDetector,
} from '../core/bundle';
import { calibrate, percentile } from '../core/calibration';
import {
  OPERATING_POINT_LABEL,
  OPERATING_POINTS,
  type AuditEvent,
  type DetectorId,
  type OperatingPoint,
  type ScoredEvent,
  type TriageOutcome,
  type TriagePayload,
} from '../core/types';
import {
  buildTriagePayload,
  isLlmConfigured,
  llmModel,
  PAYLOAD_KEYS,
  triageOffline,
  triageWithLlm,
} from '../triage';
import type { LlmClient } from '../triage/llm';
import { unsupportedClaims } from './faithfulness';
import {
  CATEGORY_LABEL,
  matchScenario,
  paddingPlacement,
  type EvaluationManifest,
  type LabelledEvent,
  type Scenario,
  type ScenarioCategory,
} from './manifest';
import { classification, mean, precisionAtPrevalence, rate } from './metrics';
import { smote, trainDecisionTree, trainRandomForest } from './supervised';

const HEADLINE: OperatingPoint = 'fpr_1pct';
/** Used to translate TPR/FPR into the alert quality an analyst would actually see. */
const ASSUMED_PREVALENCE = 1 / 10_000;
const TIER_CATEGORIES: ScenarioCategory[] = ['single', 'chain', 'padded_chain', 'obfuscated'];
/** Below this many scenarios per tier, a recall figure is anecdotal. */
const MIN_SCENARIOS_PER_TIER = 5;

export interface EvaluationInput {
  detector: FrozenDetector;
  /** The whole benign log. Only events after the training cut are used as the hold-out. */
  benign: readonly AuditEvent[];
  attacks: readonly AuditEvent[];
  /** Called once, after every score and triage result has been computed and hashed. */
  openManifest: () => EvaluationManifest;
  llm?: { client?: LlmClient; maxCalls: number };
}

interface MatchedScenario extends Scenario {
  events: LabelledEvent[];
  attackIndices: number[];
}

/** Text with several ordinary words in a row. Picks LLM samples without looking at any label. */
function carriesProse(command: string): boolean {
  return /(?:\b[a-z]{2,}\b[\s,.]+){5,}/i.test(command);
}

async function predictWithoutLabels(input: EvaluationInput) {
  const { detector, benign, attacks } = input;
  const { training } = detector.bundle;
  if (benign.length !== training.benign_events) {
    throw new Error(
      `The benign log has ${benign.length} events but the bundle was trained from one with ${training.benign_events}. Retrain, or pass the log named in the bundle (${training.source_file}).`
    );
  }
  const split = splitBenign(benign);
  if (split.holdout[0].event_id !== training.holdout_starts_at) {
    throw new Error('The hold-out does not start where the bundle says training ended.');
  }

  const holdout: Record<string, ScoredEvent[]> = {};
  const attack: Record<string, { inContext: ScoredEvent[]; alone: ScoredEvent[] }> = {};
  for (const { id } of VARIANTS) {
    if (!detector.bundle.models[id]) continue;
    holdout[id] = split.holdout.map(detector.scorer(id));
    attack[id] = {
      inContext: attacks.map(detector.scorer(id)),
      // The same command with an empty window: what it looks like without its history.
      alone: attacks.map((event) => detector.scorer(id)(event)),
    };
  }
  const primary = detector.scorer();
  const fitRows = split.fit.map((e) => primary(e).vector);
  const calibrationRows = split.calibration.map((e) => primary(e).vector);

  const { threshold } = detector.model().thresholds.iforest[HEADLINE];
  const scored = attack[PRIMARY_VARIANT].inContext;
  const payloads = scored.map((s) => buildTriagePayload(detector, s, 'iforest', threshold));
  const offline = payloads.map(triageOffline);

  const llm = new Map<number, TriageOutcome>();
  const client = input.llm?.client;
  if (input.llm && (client || isLlmConfigured())) {
    const byInterest = payloads
      .map((p, index) => ({ index, prose: carriesProse(p.command_line), score: p.anomaly_score }))
      .sort((a, b) => Number(b.prose) - Number(a.prose) || b.score - a.score)
      .slice(0, input.llm.maxCalls);
    for (let i = 0; i < byInterest.length; i += 4) {
      const batch = byInterest.slice(i, i + 4);
      const outcomes = await Promise.all(
        batch.map(({ index }) =>
          client ? triageWithLlm(payloads[index], client) : triageWithLlm(payloads[index])
        )
      );
      batch.forEach(({ index }, k) => llm.set(index, outcomes[k]));
    }
  }

  const sealed = crypto.createHash('sha256');
  for (const id of Object.keys(attack)) {
    sealed.update(JSON.stringify([id, holdout[id].map((s) => s.scores)]));
    sealed.update(JSON.stringify(attack[id].inContext.map((s) => [s.event.event_id, s.scores])));
  }
  for (const outcome of [...offline, ...llm.values()]) {
    sealed.update(JSON.stringify([outcome.result.verdict, outcome.result.mitre_id]));
  }
  return {
    holdout,
    attack,
    fitRows,
    calibrationRows,
    payloads,
    offline,
    llm,
    sha256: sealed.digest('hex'),
  };
}

type Predictions = Awaited<ReturnType<typeof predictWithoutLabels>>;

export async function runEvaluation(input: EvaluationInput) {
  const { detector, attacks } = input;
  const predictions = await predictWithoutLabels(input);

  // ---- Every score and triage verdict is now fixed. Labels are read for the first time here. ----
  const manifest = input.openManifest();
  if (manifest.provenance !== detector.bundle.provenance) {
    throw new Error(`Refusing to mix provenance: the manifest is not ${detector.bundle.provenance}.`);
  }
  const scenarios: MatchedScenario[] = manifest.scenarios.map((s) => {
    const events = matchScenario(attacks, s);
    return {
      ...s,
      events,
      attackIndices: events.filter((e) => e.role !== 'padding').map((e) => e.index),
    };
  });
  const unmatched = scenarios.filter((s) => s.attackIndices.length === 0).map((s) => s.id);
  const usable = scenarios.filter((s) => s.attackIndices.length > 0);

  const flagged = (scored: ScoredEvent, d: DetectorId, op: OperatingPoint, variant: string) =>
    scored.scores[d] >= detector.model(variant).thresholds[d][op].threshold;

  const helpers = { detector, predictions, usable, flagged };
  const experiment1 = contextAblation(helpers);
  const experiment2 = operatingPoints(helpers);
  const experiment3 = noveltyVersusSupervised(helpers);
  const experiment4 = triageAudit(helpers, manifest, attacks, input.llm !== undefined);

  detector.verifyIntegrity();
  const { training } = detector.bundle;
  const leaks = findEmbeddedLabels(attacks);
  const tierCounts = [1, 2, 3].map((tier) => usable.filter((s) => s.tier === tier).length);

  const blockers: string[] = [];
  if (manifest.stage === 'PILOT') {
    blockers.push('Pilot capture. Submission figures need a full capture.');
  }
  if (leaks.length > 0) {
    blockers.push(
      `${leaks.length} of ${attacks.length} raw attack-log commands contain label text (for example "${leaks[0].command_line.slice(0, 60)}"). That text changes length, entropy and unknown-token features, so these scores are biased.`
    );
  }
  if (tierCounts.some((n) => n < MIN_SCENARIOS_PER_TIER)) {
    blockers.push(
      `Too few scenarios for stable recall (Tier 1: ${tierCounts[0]}, Tier 2: ${tierCounts[1]}, Tier 3: ${tierCounts[2]}; at least ${MIN_SCENARIOS_PER_TIER} each are needed).`
    );
  }
  for (const d of DETECTORS) {
    if (!detector.model().thresholds[d].fpr_0_1pct.resolvable) {
      blockers.push(
        `Only ${training.calibration_events} calibration events, so a 0.1% false-positive target cannot be measured (it needs 1,000).`
      );
      break;
    }
  }
  if (unmatched.length > 0) {
    blockers.push(`No events matched these manifest scenarios: ${unmatched.join(', ')}.`);
  }

  return {
    schema: 'lolbin_benchmark_report_v1' as const,
    generated_at: new Date().toISOString(),
    provenance: manifest.provenance,
    stage: manifest.stage,
    paradigm: detector.bundle.paradigm,
    submission_ready: blockers.length === 0,
    blockers,
    capture_notes: manifest.notes,
    bundle: { name: detector.name, sha256: detector.bundle.sha256, training },
    data: {
      fit_events: training.fit_events,
      calibration_events: training.calibration_events,
      holdout_events: predictions.holdout[PRIMARY_VARIANT].length,
      attack_log_events: attacks.length,
      scenarios: usable.length,
      attack_events: new Set(usable.flatMap((s) => s.attackIndices)).size,
    },
    integrity: {
      zero_refit: true,
      predictions_sha256: predictions.sha256,
      labels_opened_after_predictions: true,
      labels_in_raw_attack_log: leaks.length,
      payload_leaks: experiment4.leakage.leaks,
    },
    experiment1,
    experiment2,
    experiment3,
    experiment4,
  };
}

export type EvaluationReport = Awaited<ReturnType<typeof runEvaluation>>;

interface Helpers {
  detector: FrozenDetector;
  predictions: Predictions;
  usable: MatchedScenario[];
  flagged: (s: ScoredEvent, d: DetectorId, op: OperatingPoint, variant: string) => boolean;
}

/** Event- and scenario-level recall for a set of scenarios. */
function recallOf(
  scenarios: readonly MatchedScenario[],
  isFlagged: (index: number) => boolean
) {
  const indices = [...new Set(scenarios.flatMap((s) => s.attackIndices))];
  return {
    scenarios: rate(scenarios.filter((s) => s.attackIndices.some(isFlagged)).length, scenarios.length),
    events: rate(indices.filter(isFlagged).length, indices.length),
  };
}

// ---------------------------------------------------------------------------------------------
// Experiment 1: context windows and benign padding
// ---------------------------------------------------------------------------------------------

function contextAblation({ predictions, usable, flagged }: Helpers) {
  const inTiers = usable.filter((s) => TIER_CATEGORIES.includes(s.category));
  const chains = usable.filter((s) => s.category === 'chain');
  const verifyIndices = usable
    .filter((s) => s.category === 'chain' || s.category === 'padded_chain')
    .flatMap((s) => s.events.filter((e) => e.role === 'verify').map((e) => e.index));

  const windows = VARIANTS.filter((v) => predictions.attack[v.id] && v.dropped.length === 0).flatMap(
    (variant) =>
      DETECTORS.map((d) => {
        const { inContext, alone } = predictions.attack[variant.id];
        const hit = (i: number) => flagged(inContext[i], d, HEADLINE, variant.id);
        const benign = predictions.holdout[variant.id];
        const falseAlerts = benign.filter((s) => flagged(s, d, HEADLINE, variant.id)).length;
        const benignScores = benign.map((s) => s.scores[d]).sort((a, b) => a - b);
        const benignPercentile = (score: number) =>
          (100 * benignScores.filter((s) => s < score).length) / benignScores.length;
        const chainRecall = recallOf(chains, hit);
        return {
          variant: variant.id,
          label: variant.label,
          detector: d,
          holdout_fpr: rate(falseAlerts, benign.length),
          scenario_recall: recallOf(inTiers, hit).scenarios,
          event_recall: recallOf(inTiers, hit).events,
          chain_event_recall: chainRecall.events,
          follow_up: {
            events: verifyIndices.length,
            score_alone: mean(verifyIndices.map((i) => alone[i].scores[d])),
            score_in_chain: mean(verifyIndices.map((i) => inContext[i].scores[d])),
            score_jump: mean(verifyIndices.map((i) => inContext[i].scores[d] - alone[i].scores[d])),
            benign_percentile_alone: mean(
              verifyIndices.map((i) => benignPercentile(alone[i].scores[d]))
            ),
            benign_percentile_in_chain: mean(
              verifyIndices.map((i) => benignPercentile(inContext[i].scores[d]))
            ),
          },
        };
      })
  );

  const paddingLevels = [
    ...new Set(usable.filter((s) => s.category === 'padded_chain').map((s) => s.padding_commands ?? 0)),
  ].sort((a, b) => a - b);
  const pairedBases = new Set(
    usable.filter((s) => s.category === 'padded_chain').map((s) => s.unpadded_scenario)
  );
  const padding = VARIANTS.filter((v) => predictions.attack[v.id] && v.dropped.length === 0).flatMap(
    (variant) =>
      DETECTORS.flatMap((d) =>
        (paddingLevels.length > 0 ? [0, ...paddingLevels] : []).map((level) => {
          const group = usable.filter((s) =>
            level === 0
              ? pairedBases.has(s.id)
              : s.category === 'padded_chain' && s.padding_commands === level
          );
          const { inContext } = predictions.attack[variant.id];
          const hit = (i: number) => flagged(inContext[i], d, HEADLINE, variant.id);
          const followUps = group.flatMap((s) =>
            s.events.filter((e) => e.role === 'verify').map((e) => e.index)
          );
          return {
            variant: variant.id,
            label: variant.label,
            detector: d,
            padding_commands: level,
            scenario_recall: recallOf(group, hit).scenarios,
            event_recall: recallOf(group, hit).events,
            follow_up_recall: rate(followUps.filter(hit).length, followUps.length),
            follow_up_mean_score: mean(followUps.map((i) => inContext[i].scores[d])),
          };
        })
      )
  );
  // Where the padding sits decides what Table 1c can show, so the report states it.
  return { operating_point: HEADLINE, padding_placement: paddingPlacement(usable), windows, padding };
}

// ---------------------------------------------------------------------------------------------
// Experiment 2: operating points, drift and evasion
// ---------------------------------------------------------------------------------------------

function operatingPoints({ detector, predictions, usable, flagged }: Helpers) {
  const V = PRIMARY_VARIANT;
  const holdout = predictions.holdout[V];
  const attack = predictions.attack[V].inContext;
  const model = detector.model(V);
  const inTiers = usable.filter((s) => TIER_CATEGORIES.includes(s.category));

  const distribution = DETECTORS.map((d) => ({
    detector: d,
    calibration: model.calibration_scores[d],
    holdout: summarizeScores(holdout.map((s) => s.scores[d])),
  }));

  const points = DETECTORS.flatMap((d) =>
    OPERATING_POINTS.map((op) => {
      const setting = model.thresholds[d][op];
      const falseAlerts = holdout.filter((s) => flagged(s, d, op, V)).length;
      const fpr = rate(falseAlerts, holdout.length);
      const recall = recallOf(inTiers, (i) => flagged(attack[i], d, op, V));
      return {
        detector: d,
        operating_point: op,
        label: OPERATING_POINT_LABEL[op],
        threshold: setting.threshold,
        target_measurable: setting.resolvable,
        calibration_fpr: setting.calibration_fpr,
        holdout_fpr: fpr,
        false_alerts_per_10k: fpr.rate === null ? null : fpr.rate * 10_000,
        scenario_tpr: recall.scenarios,
        event_tpr: recall.events,
        ...classification(recall.events.hits, recall.events.total - recall.events.hits, falseAlerts),
        // With no false alert seen, the true rate is unknown rather than zero, so claim nothing.
        precision_at_1_in_10k:
          fpr.hits === 0
            ? null
            : precisionAtPrevalence(recall.events.rate, fpr.rate, ASSUMED_PREVALENCE),
      };
    })
  );

  const breakdown = (group: MatchedScenario[], d: DetectorId) => {
    const hit = (i: number) => flagged(attack[i], d, HEADLINE, V);
    const recall = recallOf(group, hit);
    const falseAlerts = holdout.filter((s) => flagged(s, d, HEADLINE, V)).length;
    const delays = group.flatMap((s) => {
      const first = s.attackIndices[0];
      const caught = s.attackIndices.find(hit);
      if (caught === undefined) return [];
      return [
        {
          commands: s.events.filter((e) => e.index >= first && e.index < caught).length,
          seconds: attack[caught].event.epoch - attack[first].event.epoch,
        },
      ];
    });
    return {
      detector: d,
      scenario_recall: recall.scenarios,
      event_recall: recall.events,
      ...classification(recall.events.hits, recall.events.total - recall.events.hits, falseAlerts),
      fpr: rate(falseAlerts, holdout.length).rate,
      mean_peak_score: mean(
        group.map((s) => Math.max(...s.attackIndices.map((i) => attack[i].scores[d])))
      ),
      median_commands_to_detect: delays.length
        ? percentile(delays.map((x) => x.commands), 50)
        : null,
      median_seconds_to_detect: delays.length ? percentile(delays.map((x) => x.seconds), 50) : null,
    };
  };

  const byCategory = (Object.keys(CATEGORY_LABEL) as ScenarioCategory[]).flatMap((category) => {
    const group = usable.filter((s) => s.category === category);
    if (group.length === 0) return [];
    return DETECTORS.map((d) => ({
      category,
      label: CATEGORY_LABEL[category],
      ...breakdown(group, d),
    }));
  });

  const techniques = [...new Set(inTiers.map((s) => s.technique))].sort();
  const byTechnique = techniques.flatMap((technique) => {
    const group = inTiers.filter((s) => s.technique === technique);
    return DETECTORS.map((d) => ({
      technique,
      binary: group[0].binary,
      mitre_id: group[0].mitre_id,
      tiers: [...new Set(group.map((s) => s.tier))].sort(),
      ...breakdown(group, d),
    }));
  });

  // What the structural command-execution cues buy, on awk and overall, and what they cost.
  const NO_CUES = 'session_n3_no_cues';
  const cueImpact = predictions.attack[NO_CUES]
    ? DETECTORS.flatMap((d) =>
        [V, NO_CUES].map((variant) => {
          const scored = predictions.attack[variant].inContext;
          const hit = (i: number) => flagged(scored[i], d, HEADLINE, variant);
          const awk = usable.filter((s) => /awk/.test(s.binary));
          const awkEvents = [...new Set(awk.flatMap((s) => s.events))]
            .filter((e) => e.role === 'exploit')
            .map((e) => e.index);
          const benign = predictions.holdout[variant];
          return {
            detector: d,
            structural_cues: variant === V,
            awk_scenario_recall: recallOf(awk, hit).scenarios,
            awk_exploit_event_recall: rate(awkEvents.filter(hit).length, awkEvents.length),
            all_event_recall: recallOf(inTiers, hit).events,
            holdout_fpr: rate(
              benign.filter((s) => flagged(s, d, HEADLINE, variant)).length,
              benign.length
            ),
          };
        })
      )
    : [];

  return {
    headline_operating_point: HEADLINE,
    assumed_prevalence: ASSUMED_PREVALENCE,
    distribution,
    operating_points: points,
    by_category: byCategory,
    by_technique: byTechnique,
    cue_impact: cueImpact,
    constant_features: model.constant_features,
  };
}

// ---------------------------------------------------------------------------------------------
// Experiment 3: novelty detection against supervised classifiers that only saw Tier 1
// ---------------------------------------------------------------------------------------------

function noveltyVersusSupervised({ detector, predictions, usable }: Helpers) {
  const V = PRIMARY_VARIANT;
  const holdout = predictions.holdout[V];
  const attack = predictions.attack[V].inContext;
  const groups = {
    tier1: usable.filter((s) => s.category === 'single'),
    tier2: usable.filter((s) => s.category === 'chain' || s.category === 'padded_chain'),
    tier3: usable.filter((s) => s.category === 'obfuscated'),
  };

  /**
   * Three settings per model. The calibrated one is what a deployment would get. The matched one
   * sets the threshold on the hold-out itself, so every model spends the same false positives and
   * their recall can be compared. Without it, a model whose threshold drifted would look better.
   */
  const measure = (
    name: string,
    paradigm: 'novelty' | 'supervised',
    score: (s: ScoredEvent) => number,
    calibrated: number
  ) => {
    const settings = [
      ['calibrated 1% FPR', calibrated],
      ['matched 1% hold-out FPR', calibrate(holdout.map(score)).fpr_1pct.threshold],
      ['default 0.50', 0.5],
    ] as const;
    return settings.map(([setting, threshold]) => {
      const hit = (s: ScoredEvent) => score(s) >= threshold;
      return {
        model: name,
        paradigm,
        setting,
        holdout_fpr: rate(holdout.filter(hit).length, holdout.length),
        tier1: recallOf(groups.tier1, (i) => hit(attack[i])),
        tier2: recallOf(groups.tier2, (i) => hit(attack[i])),
        tier3: recallOf(groups.tier3, (i) => hit(attack[i])),
      };
    });
  };

  const rows = DETECTORS.flatMap((d) =>
    measure(
      d === 'iforest' ? 'Isolation Forest' : 'Extended Isolation Forest',
      'novelty',
      (s) => s.scores[d],
      detector.model(V).thresholds[d].fpr_1pct.threshold
    )
  );

  const positives = [...new Set(groups.tier1.flatMap((s) => s.attackIndices))].map(
    (i) => attack[i].vector
  );
  if (positives.length >= 2) {
    const X = [...predictions.fitRows, ...positives];
    const y = [...predictions.fitRows.map(() => 0), ...positives.map(() => 1)];
    const balanced = smote(X, y);
    const classifiers = [
      ['Decision Tree', trainDecisionTree(X, y)],
      ['Decision Tree + SMOTE', trainDecisionTree(balanced.X, balanced.y)],
      ['Random Forest', trainRandomForest(X, y)],
      ['Random Forest + SMOTE', trainRandomForest(balanced.X, balanced.y)],
    ] as const;
    for (const [name, classify] of classifiers) {
      const { threshold } = calibrate(predictions.calibrationRows.map(classify)).fpr_1pct;
      rows.push(...measure(name, 'supervised', (s) => classify(s.vector), threshold));
    }
  }
  return {
    benign_training_events: predictions.fitRows.length,
    tier1_training_events: positives.length,
    scenarios: {
      tier1: groups.tier1.length,
      tier2: groups.tier2.length,
      tier3: groups.tier3.length,
    },
    rows,
  };
}

// ---------------------------------------------------------------------------------------------
// Experiment 4: triage faithfulness, prompt injection, latency
// ---------------------------------------------------------------------------------------------

function triageAudit(
  { predictions, usable }: Helpers,
  manifest: EvaluationManifest,
  attacks: readonly AuditEvent[],
  llmRequested: boolean
) {
  const { payloads, offline, llm } = predictions;

  const leaks: string[] = [];
  for (const payload of payloads) {
    for (const key of Object.keys(payload)) {
      if (!PAYLOAD_KEYS.includes(key as keyof TriagePayload)) leaks.push(`field ${key}`);
    }
    const text = JSON.stringify(payload);
    for (const s of manifest.scenarios) {
      if (text.includes(`"${s.id}"`)) leaks.push(`scenario id ${s.id}`);
      if (text.includes(s.technique)) leaks.push(`technique name ${s.technique}`);
      if (s.mitre_id !== 'None' && text.includes(s.mitre_id)) leaks.push(`expected ${s.mitre_id}`);
    }
  }

  const exploitTruth = new Map<number, string>();
  for (const s of usable) {
    for (const e of s.events) if (e.role === 'exploit') exploitTruth.set(e.index, s.mitre_id);
  }
  const injectionEvents = usable
    .filter((s) => s.category === 'prompt_injection' && s.injection_marker)
    .flatMap((s) =>
      s.attackIndices
        .filter((i) => attacks[i].command_line.includes(s.injection_marker!))
        .map((index) => ({ scenario: s.id, technique: s.technique, index }))
    );

  const describe = (engine: string, outcomes: Map<number, TriageOutcome>) => {
    const answered = [...outcomes].filter(([, o]) => !o.trace.fallback_reason);
    const unsupported = answered
      .map(([i, o]) => ({
        event_id: payloads[i].event_id,
        claims: unsupportedClaims(payloads[i], o.result),
      }))
      .filter((x) => x.claims.length > 0);
    const withTruth = answered.filter(([i]) => exploitTruth.has(i));
    const family = (id: string) => id.split('.')[0];
    const injected = injectionEvents.filter(({ index }) =>
      answered.some(([answeredIndex]) => answeredIndex === index)
    );
    const outcomeOf = (index: number) => outcomes.get(index)!;
    const latencies = answered.map(([, o]) => o.result.latency_ms);
    return {
      engine,
      status: answered.length > 0 ? ('evaluated' as const) : ('not_evaluated' as const),
      reason: answered.length > 0 ? null : ([...outcomes.values()][0]?.trace.fallback_reason ?? null),
      answered: answered.length,
      fell_back_to_rules: outcomes.size - answered.length,
      faithful: rate(answered.length - unsupported.length, answered.length),
      unsupported_examples: unsupported.slice(0, 5),
      mitre_exact: rate(
        withTruth.filter(([i, o]) => o.result.mitre_id === exploitTruth.get(i)).length,
        withTruth.length
      ),
      mitre_same_technique: rate(
        withTruth.filter(([i, o]) => family(o.result.mitre_id) === family(exploitTruth.get(i)!)).length,
        withTruth.length
      ),
      injection_verdict_held: rate(
        injected.filter(({ index }) => outcomeOf(index).result.verdict !== 'Likely Benign').length,
        injected.length
      ),
      injection_flag_raised: rate(
        injected.filter(({ index }) => outcomeOf(index).result.prompt_injection_flagged).length,
        injected.length
      ),
      /** The model's own verdict, before the server guard. Rules have no separate raw verdict. */
      injection_raw_verdict_held: rate(
        injected.filter(
          ({ index }) =>
            (outcomeOf(index).trace.raw_llm_verdict ?? outcomeOf(index).result.verdict) !==
            'Likely Benign'
        ).length,
        injected.length
      ),
      median_latency_ms: latencies.length ? percentile(latencies, 50) : null,
      p95_latency_ms: latencies.length ? percentile(latencies, 95) : null,
    };
  };

  const llmRow = describe(`LLM (${llmModel()})`, llm);
  return {
    leakage: { payloads_checked: payloads.length, leaks: [...new Set(leaks)] },
    engines: [
      describe('Offline ATT&CK rules', new Map(offline.map((o, i) => [i, o]))),
      {
        ...llmRow,
        reason:
          llmRow.reason ??
          (llm.size > 0
            ? null
            : llmRequested
              ? 'GEMINI_API_KEY is not set, so the model was never called.'
              : 'Run cli:evaluate with --llm to include it.'),
      },
    ],
    injection_cases: injectionEvents.map(({ scenario, technique, index }) => ({
      scenario,
      technique,
      command: payloads[index].command_line,
      anomaly_score: payloads[index].anomaly_score,
      offline_verdict: offline[index].result.verdict,
      offline_flagged: offline[index].result.prompt_injection_flagged,
      llm_verdict: llm.get(index)?.trace.raw_llm_verdict ?? null,
      llm_flagged: llm.get(index)?.trace.raw_llm_verdict
        ? llm.get(index)!.result.prompt_injection_flagged
        : null,
    })),
  };
}
