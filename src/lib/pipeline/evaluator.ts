import { TelemetryFeatureExtractor } from './featureExtractor';
import { AnomalyDetector, percentile } from './isolationForest';
import { explainAnomalyOffline } from './explainer';
import {
  smoteOversample,
  SupervisedDecisionTree,
  SupervisedRandomForest,
} from './supervised';
import type {
  AttributionSampleRow,
  BenignDistributionStats,
  ContextAmplificationResult,
  DataProvenance,
  EvaluationReport,
  FrozenModelBundle,
  SupervisedComparisonRow,
  TechniqueMetricRow,
  TelemetryEvent,
  TierMetricRow,
  WindowAblationRow,
  WindowComparisonRow,
} from './types';

export interface EvaluatedLabeledGroup {
  events: TelemetryEvent[];
  tier: 'benign' | 'tier1' | 'tier2' | 'tier3' | 'recon_stress';
  technique: string;
  mitre_id: string;
  is_attack: boolean;
  contains_isolated_probe?: string;
}

export interface RunEvaluationParams {
  bundle: FrozenModelBundle;
  bundleName: string;
  extractor: TelemetryFeatureExtractor;
  detector: AnomalyDetector;
  benignTrainEvents: TelemetryEvent[];
  benignHoldoutEvents: TelemetryEvent[];
  attackGroups: EvaluatedLabeledGroup[];
  threshold?: number;
  provenance: DataProvenance;
}

const FORBIDDEN_PAYLOAD_KEYS = [
  'label',
  'tier',
  'technique',
  'mitre_technique_id',
  'source_provenance',
];

function safeDiv(num: number, den: number): number {
  return den > 0 ? num / den : 0;
}

function binaryMetrics(
  yTrue: number[],
  yPred: number[]
): { precision: number; recall: number; f1: number; fpr: number; tp: number; fp: number; tn: number; fn: number } {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  for (let i = 0; i < yTrue.length; i++) {
    if (yTrue[i] === 1 && yPred[i] === 1) tp++;
    else if (yTrue[i] === 0 && yPred[i] === 1) fp++;
    else if (yTrue[i] === 0 && yPred[i] === 0) tn++;
    else fn++;
  }
  const precision = safeDiv(tp, tp + fp);
  const recall = safeDiv(tp, tp + fn);
  const f1 = safeDiv(2 * precision * recall, precision + recall);
  const fpr = safeDiv(fp, fp + tn);
  return { precision, recall, f1, fpr, tp, fp, tn, fn };
}

function fmt(v: number): string {
  return v.toFixed(4);
}

function computeBenignStats(scores: number[], threshold: number): BenignDistributionStats {
  if (scores.length === 0) {
    return {
      count: 0,
      min: 0,
      median: 0,
      p90: 0,
      p95: 0,
      p99: 0,
      max: 0,
      pct_under_020: 0,
      fpr_at_050: 0,
      fpr_at_threshold: 0,
    };
  }
  const under020 = scores.filter((s) => s < 0.2).length / scores.length;
  const fpr050 = scores.filter((s) => s >= 0.5).length / scores.length;
  const fprThr = scores.filter((s) => s >= threshold).length / scores.length;
  return {
    count: scores.length,
    min: Number(Math.min(...scores).toFixed(4)),
    median: Number(percentile(scores, 50).toFixed(4)),
    p90: Number(percentile(scores, 90).toFixed(4)),
    p95: Number(percentile(scores, 95).toFixed(4)),
    p99: Number(percentile(scores, 99).toFixed(4)),
    max: Number(Math.max(...scores).toFixed(4)),
    pct_under_020: Number((under020 * 100).toFixed(1)),
    fpr_at_050: Number(fpr050.toFixed(4)),
    fpr_at_threshold: Number(fprThr.toFixed(4)),
  };
}

/**
 * Strips any ground-truth label fields before evaluation scoring so neither the feature
 * extractor, detector, nor SOC explainer can read them (zero-leakage guarantee).
 */
function stripGroundTruthForInference(events: TelemetryEvent[]): TelemetryEvent[] {
  return events.map((ev) => ({
    ...ev,
    label: 'unknown',
    tier: 0,
    technique: 'Unknown',
    mitre_technique_id: 'None',
  }));
}

/**
 * Runs the complete 4-experiment academic evaluation suite using a frozen zero-refit
 * Isolation Forest bundle plus separate ground-truth group metadata (never injected
 * into detector or attribution payloads).
 */
export function runEvaluationSuite(params: RunEvaluationParams): EvaluationReport {
  const {
    bundle,
    bundleName,
    extractor,
    detector,
    benignTrainEvents,
    benignHoldoutEvents,
    attackGroups,
    provenance,
  } = params;
  const threshold = params.threshold ?? 0.5;

  const initialExtractorFits = extractor.fitCallCount;
  const initialDetectorFits = detector.fitCallCount;

  // Prepare sanitized streams (labels stripped strictly before scoring)
  const cleanHoldout = stripGroundTruthForInference(benignHoldoutEvents);
  const { X: XHoldout } = extractor.transform(cleanHoldout, 'window');
  const holdoutPred = detector.predictAnomaly(XHoldout);
  const benignStats = computeBenignStats(holdoutPred.scores, threshold);

  // Score every labeled group with the FROZEN bundle
  interface ScoredGroup {
    group: EvaluatedLabeledGroup;
    cleanEvents: TelemetryEvent[];
    X: number[][];
    metadataList: ReturnType<TelemetryFeatureExtractor['transform']>['metadataList'];
    scores: number[];
    preds: number[];
    latencyMsPerEv: number;
  }

  const scoredGroups: ScoredGroup[] = attackGroups.map((group) => {
    const cleanEvents = stripGroundTruthForInference(group.events);
    const t0 = performance.now();
    const { X, metadataList } = extractor.transform(cleanEvents, 'window');
    const pred = detector.predictAnomaly(X);
    const dt = performance.now() - t0;
    return {
      group,
      cleanEvents,
      X,
      metadataList,
      scores: pred.scores,
      preds: pred.scores.map((s) => (s >= threshold ? 1 : 0)),
      latencyMsPerEv: cleanEvents.length > 0 ? dt / cleanEvents.length : 0,
    };
  });

  // Verify zero refitting on the frozen bundle
  const zeroRefitVerified =
    extractor.fitCallCount === initialExtractorFits &&
    detector.fitCallCount === initialDetectorFits &&
    extractor.isFrozen &&
    detector.isFrozen;

  // Primary attack groups (Tiers 1-3, excluding recon_stress for primary attack totals)
  const primaryAttackGroups = scoredGroups.filter(
    (sg) => sg.group.is_attack && sg.group.tier !== 'recon_stress'
  );
  const reconGroups = scoredGroups.filter((sg) => sg.group.tier === 'recon_stress');

  // --- Experiment 1: Isolated vs Sliding Window (N=3, 4, 5) Ablation ---
  const buildCombinedLabelsAndPreds = (mode: 'isolated' | 'window', winSize: number) => {
    const ext =
      mode === 'window' && winSize === extractor.windowSize
        ? extractor
        : new TelemetryFeatureExtractor({ windowSize: winSize }).fit(
            stripGroundTruthForInference(benignTrainEvents)
          );
    const det =
      mode === 'window' && winSize === extractor.windowSize
        ? detector
        : (() => {
            const { X: XTr, featureNames } = ext.transform(
              stripGroundTruthForInference(benignTrainEvents),
              mode
            );
            return new AnomalyDetector(
              bundle.detector_state.contamination,
              bundle.detector_state.nEstimators,
              bundle.detector_state.randomState
            ).fitUnsupervised(XTr, featureNames);
          })();

    const t0 = performance.now();
    const { X: XH } = ext.transform(cleanHoldout, mode);
    const hPred = det.predictAnomaly(XH).scores.map((s) => (s >= threshold ? 1 : 0));

    const yTrue: number[] = new Array(cleanHoldout.length).fill(0);
    const yPred: number[] = [...hPred];
    let totalEv = cleanHoldout.length;

    for (const sg of primaryAttackGroups) {
      const { X: XA } = ext.transform(sg.cleanEvents, mode);
      const aPred = det.predictAnomaly(XA).scores.map((s) => (s >= threshold ? 1 : 0));
      for (let i = 0; i < aPred.length; i++) {
        yTrue.push(1);
        yPred.push(aPred[i]);
      }
      totalEv += sg.cleanEvents.length;
    }

    const dt = performance.now() - t0;
    return {
      metrics: binaryMetrics(yTrue, yPred),
      latencyMs: totalEv > 0 ? dt / totalEv : 0,
    };
  };

  const isoRes = buildCombinedLabelsAndPreds('isolated', 1);
  const win3Res = buildCombinedLabelsAndPreds('window', 3);
  const win4Res = buildCombinedLabelsAndPreds('window', 4);
  const win5Res = buildCombinedLabelsAndPreds('window', 5);

  const experiment1_isolated_vs_window: WindowComparisonRow[] = [
    {
      Mode: 'Isolated (Single Command)',
      Precision: fmt(isoRes.metrics.precision),
      Recall: fmt(isoRes.metrics.recall),
      'F1-Score': fmt(isoRes.metrics.f1),
      FPR: fmt(isoRes.metrics.fpr),
      'Latency/Ev (ms)': isoRes.latencyMs.toFixed(2),
    },
    {
      Mode: `Sliding Window (N=${extractor.windowSize}, Frozen)`,
      Precision: fmt(win3Res.metrics.precision),
      Recall: fmt(win3Res.metrics.recall),
      'F1-Score': fmt(win3Res.metrics.f1),
      FPR: fmt(win3Res.metrics.fpr),
      'Latency/Ev (ms)': win3Res.latencyMs.toFixed(2),
    },
  ];

  const experiment1b_window_size_ablation: WindowAblationRow[] = [
    {
      'Window Size': 'N = 3',
      Precision: fmt(win3Res.metrics.precision),
      Recall: fmt(win3Res.metrics.recall),
      'F1-Score': fmt(win3Res.metrics.f1),
      FPR: fmt(win3Res.metrics.fpr),
      'Latency/Ev (ms)': win3Res.latencyMs.toFixed(2),
      'Operational Trade-off': 'Low lag; balanced precision & immediate escalation alerts',
    },
    {
      'Window Size': 'N = 4',
      Precision: fmt(win4Res.metrics.precision),
      Recall: fmt(win4Res.metrics.recall),
      'F1-Score': fmt(win4Res.metrics.f1),
      FPR: fmt(win4Res.metrics.fpr),
      'Latency/Ev (ms)': win4Res.latencyMs.toFixed(2),
      'Operational Trade-off': 'Wider context carry-over across multi-step chains',
    },
    {
      'Window Size': 'N = 5',
      Precision: fmt(win5Res.metrics.precision),
      Recall: fmt(win5Res.metrics.recall),
      'F1-Score': fmt(win5Res.metrics.f1),
      FPR: fmt(win5Res.metrics.fpr),
      'Latency/Ev (ms)': win5Res.latencyMs.toFixed(2),
      'Operational Trade-off': 'Longest memory; may carry anomaly tail into trailing benign commands',
    },
  ];

  // Explicit check: identical benign command (e.g. `id`) in isolation vs inside an active chain
  let contextAmplification: ContextAmplificationResult | null = null;
  const isolatedIdScores: number[] = [];
  for (let i = 0; i < cleanHoldout.length; i++) {
    const cmd = (cleanHoldout[i].command_line || '').trim();
    if (cmd === 'id' || cmd === '/usr/bin/id') {
      isolatedIdScores.push(holdoutPred.scores[i]);
    }
  }
  const chainIdScores: number[] = [];
  for (const sg of scoredGroups.filter((s) => s.group.tier === 'tier2')) {
    for (let i = 0; i < sg.cleanEvents.length; i++) {
      const cmd = (sg.cleanEvents[i].command_line || '').trim();
      if (cmd === 'id' || cmd === '/usr/bin/id') {
        chainIdScores.push(sg.scores[i]);
      }
    }
  }
  if (isolatedIdScores.length > 0 && chainIdScores.length > 0) {
    const isoMed = percentile(isolatedIdScores, 50);
    const chainPeak = Math.max(...chainIdScores);
    contextAmplification = {
      probe_command: 'id',
      isolated_median_score: Number(isoMed.toFixed(4)),
      in_chain_peak_score: Number(chainPeak.toFixed(4)),
      delta: Number((chainPeak - isoMed).toFixed(4)),
      note:
        chainPeak > isoMed + 0.1
          ? 'Sliding-window context elevated the anomaly score of identical command `id` during an active exploit chain.'
          : 'Measured difference between isolated and chained `id` executions.',
    };
  }

  // --- Experiment 2: Per-Tier Performance + Time-to-Detect ---
  const holdoutYPred = holdoutPred.scores.map((s) => (s >= threshold ? 1 : 0));
  const tierLabels: Array<{ key: EvaluatedLabeledGroup['tier']; title: string }> = [
    { key: 'tier1', title: 'Tier 1: Overt Single-Command GTFOBins' },
    { key: 'tier2', title: 'Tier 2: Multi-Step Chained Sequences' },
    { key: 'tier3', title: 'Tier 3: Obfuscated / Evasive GTFOBins' },
  ];

  const experiment2_tiers: TierMetricRow[] = tierLabels.map(({ key, title }) => {
    const tierGroups = scoredGroups.filter((sg) => sg.group.tier === key);
    const yTrue: number[] = new Array(cleanHoldout.length).fill(0);
    const yPred: number[] = [...holdoutYPred];
    let attackCount = 0;
    const ttdCmds: number[] = [];
    const ttdSecs: number[] = [];

    for (const sg of tierGroups) {
      attackCount += sg.cleanEvents.length;
      let detectedIdx = -1;
      for (let i = 0; i < sg.preds.length; i++) {
        yTrue.push(1);
        yPred.push(sg.preds[i]);
        if (detectedIdx === -1 && sg.preds[i] === 1) detectedIdx = i;
      }
      if (detectedIdx !== -1 && sg.cleanEvents.length > 0) {
        ttdCmds.push(detectedIdx + 1);
        const startMs = Date.parse(sg.cleanEvents[0].timestamp || '');
        const detMs = Date.parse(sg.cleanEvents[detectedIdx].timestamp || '');
        if (!Number.isNaN(startMs) && !Number.isNaN(detMs)) {
          ttdSecs.push(Math.max(0, (detMs - startMs) / 1000));
        }
      }
    }

    const m = binaryMetrics(yTrue, yPred);
    const meanTtdCmd =
      ttdCmds.length > 0
        ? (ttdCmds.reduce((a, b) => a + b, 0) / ttdCmds.length).toFixed(1)
        : '—';
    const meanTtdSec =
      ttdSecs.length > 0
        ? (ttdSecs.reduce((a, b) => a + b, 0) / ttdSecs.length).toFixed(2)
        : '—';

    return {
      'Attack Evaluation Tier': title,
      'Attack Events': attackCount,
      'Benign Test (Fold)': cleanHoldout.length,
      Precision: fmt(m.precision),
      Recall: fmt(m.recall),
      'F1-Score': fmt(m.f1),
      'Tier FPR': fmt(m.fpr),
      'Mean TTD (cmds)': meanTtdCmd,
      'Mean TTD (sec)': meanTtdSec,
    };
  });

  // --- Experiment 2b: Per-Technique Matrix ---
  const experiment2_techniques: TechniqueMetricRow[] = scoredGroups.map((sg) => {
    const flagged = sg.preds.filter((p) => p === 1).length;
    const total = sg.cleanEvents.length;
    const recall = total > 0 ? flagged / total : 0;
    const peak = sg.scores.length > 0 ? Math.max(...sg.scores) : 0;
    const mean = sg.scores.length > 0 ? sg.scores.reduce((a, b) => a + b, 0) / sg.scores.length : 0;
    const status: 'Caught' | 'Partial' | 'Missed' =
      flagged === total && total > 0 ? 'Caught' : flagged > 0 ? 'Partial' : 'Missed';
    return {
      Technique: sg.group.technique,
      Tier: sg.group.tier,
      'MITRE ID': sg.group.mitre_id,
      Events: total,
      Flagged: flagged,
      Recall: fmt(recall),
      'Peak Score': peak.toFixed(4),
      'Mean Score': mean.toFixed(4),
      Status: status,
    };
  });

  // --- Experiment 3: Supervised vs Unsupervised Contrast (Stamp 2022) ---
  const experiment3_supervised_comparison: SupervisedComparisonRow[] = [];
  const tier1Groups = scoredGroups.filter((sg) => sg.group.tier === 'tier1');
  const unseenT2T3Groups = scoredGroups.filter(
    (sg) => sg.group.tier === 'tier2' || sg.group.tier === 'tier3'
  );

  if (tier1Groups.length > 0 && unseenT2T3Groups.length > 0 && benignTrainEvents.length > 0) {
    const { X: XBenignTr } = extractor.transform(
      stripGroundTruthForInference(benignTrainEvents),
      'window'
    );
    const supTrainX: number[][] = [...XBenignTr];
    const supTrainY: number[] = new Array(XBenignTr.length).fill(0);
    for (const sg of tier1Groups) {
      for (const row of sg.X) {
        supTrainX.push(row);
        supTrainY.push(1);
      }
    }

    const supTestX: number[][] = [...XHoldout];
    const supTestY: number[] = new Array(XHoldout.length).fill(0);
    const isoTestPred: number[] = [...holdoutYPred];
    for (const sg of unseenT2T3Groups) {
      for (let i = 0; i < sg.X.length; i++) {
        supTestX.push(sg.X[i]);
        supTestY.push(1);
        isoTestPred.push(sg.preds[i]);
      }
    }

    const balanced = smoteOversample(supTrainX, supTrainY, 5, 42, 0.5);
    const dtModel = new SupervisedDecisionTree(8, 42).fit(balanced.X, balanced.y);
    const rfModel = new SupervisedRandomForest(25, 10, 42).fit(balanced.X, balanced.y);

    const isoM = binaryMetrics(supTestY, isoTestPred);
    const dtM = binaryMetrics(supTestY, dtModel.predict(supTestX, 0.5));
    const rfM = binaryMetrics(supTestY, rfModel.predict(supTestX, 0.5));

    experiment3_supervised_comparison.push(
      {
        'Model Architecture': 'Isolation Forest (Unsupervised, Frozen)',
        Precision: fmt(isoM.precision),
        Recall: fmt(isoM.recall),
        'F1-Score': fmt(isoM.f1),
        FPR: fmt(isoM.fpr),
        'Evaluation Scope': 'Zero-shot on unseen Tier 2 & Tier 3 (trained benign-only)',
      },
      {
        'Model Architecture': 'Random Forest (SMOTE + Balanced)',
        Precision: fmt(rfM.precision),
        Recall: fmt(rfM.recall),
        'F1-Score': fmt(rfM.f1),
        FPR: fmt(rfM.fpr),
        'Evaluation Scope': 'Trained on Tier 1 only -> Tested on unseen Tier 2 & Tier 3',
      },
      {
        'Model Architecture': 'Decision Tree (SMOTE + Balanced)',
        Precision: fmt(dtM.precision),
        Recall: fmt(dtM.recall),
        'F1-Score': fmt(dtM.f1),
        FPR: fmt(dtM.fpr),
        'Evaluation Scope': 'Trained on Tier 1 only -> Tested on unseen Tier 2 & Tier 3',
      }
    );
  }

  // --- Experiment 4: Zero-Shot SOC Attribution & Label Leakage Audit ---
  const experiment4_llm_attribution_sample: AttributionSampleRow[] = [];
  let leakedKeysDetected = 0;
  for (const sg of primaryAttackGroups.slice(0, 8)) {
    if (sg.cleanEvents.length === 0) continue;
    let peakIdx = 0;
    for (let i = 1; i < sg.scores.length; i++) {
      if (sg.scores[i] > sg.scores[peakIdx]) peakIdx = i;
    }
    const payload = detector.buildAnomalyPayload(
      sg.X[peakIdx],
      sg.metadataList[peakIdx],
      sg.scores[peakIdx]
    );
    const payloadKeys = Object.keys(payload);
    for (const bad of FORBIDDEN_PAYLOAD_KEYS) {
      if (payloadKeys.includes(bad)) leakedKeysDetected++;
    }
    const exp = explainAnomalyOffline(payload);
    const cmd = sg.cleanEvents[peakIdx].command_line || '';
    experiment4_llm_attribution_sample.push({
      Process: sg.cleanEvents[peakIdx].process_name,
      'Command Sample': cmd.length > 55 ? `${cmd.slice(0, 55)}...` : cmd,
      'Ground Truth Technique': sg.group.technique,
      'LLM Verdict': exp.verdict,
      'Attributed Technique': exp.attributed_technique,
      'MITRE ID': exp.mitre_id,
      Confidence: exp.confidence_score.toFixed(2),
    });
  }

  // --- Honest Limitations & Recon Diversity Ablation ---
  const techniqueMisses = experiment2_techniques
    .filter((row) => row.Tier !== 'recon_stress' && row.Status === 'Missed')
    .map((row) => ({
      technique: row.Technique,
      tier: row.Tier,
      peak_score: Number(row['Peak Score']),
      diagnosis:
        row.Technique.toLowerCase().includes('awk')
          ? 'Short inline interpreter command may remain close to benign admin entropy/length distributions unless privilege-transition or subshell-exec deviation dominates.'
          : 'All events remained below the calibrated anomaly threshold; retained transparently without score overrides.',
    }));

  let reconStressSummary: EvaluationReport['honest_limitations']['recon_stress_summary'] = null;
  if (reconGroups.length > 0) {
    const allReconEvents = reconGroups.flatMap((g) => g.cleanEvents);
    const allReconScores = reconGroups.flatMap((g) => g.scores);
    const reconFlagged = allReconScores.filter((s) => s >= threshold).length;
    const reconPeak = allReconScores.length > 0 ? Math.max(...allReconScores) : 0;

    // Optional ablation: evaluate recon-diversity feature impact transparently
    const ablExt = new TelemetryFeatureExtractor({
      windowSize: extractor.windowSize,
      includeReconAblation: true,
    }).fit(stripGroundTruthForInference(benignTrainEvents));
    const { X: XAblTr, featureNames: ablNames } = ablExt.transform(
      stripGroundTruthForInference(benignTrainEvents),
      'window'
    );
    const ablDet = new AnomalyDetector(
      bundle.detector_state.contamination,
      bundle.detector_state.nEstimators,
      bundle.detector_state.randomState
    ).fitUnsupervised(XAblTr, ablNames);
    const { X: XAblBenign } = ablExt.transform(cleanHoldout, 'window');
    const { X: XAblRecon } = ablExt.transform(allReconEvents, 'window');
    const ablBenignFpr =
      XAblBenign.length > 0
        ? ablDet.predictAnomaly(XAblBenign).scores.filter((s) => s >= threshold).length /
          XAblBenign.length
        : 0;
    const ablReconRec =
      XAblRecon.length > 0
        ? ablDet.predictAnomaly(XAblRecon).scores.filter((s) => s >= threshold).length /
          XAblRecon.length
        : 0;

    reconStressSummary = {
      events: allReconEvents.length,
      flagged: reconFlagged,
      peak_score: Number(reconPeak.toFixed(4)),
      baseline_note:
        'Low-signal reconnaissance chains (whoami, id, hostname, uname, groups, ls, pwd) lack privilege transitions and suspicious tokens; non-detection reflects the expected SLR (2026) boundary of unsupervised Isolation Forest.',
      recon_ablation_recall: fmt(ablReconRec),
      recon_ablation_benign_fpr: fmt(ablBenignFpr),
    };
  }

  return {
    schema_version: '1.0.0',
    provenance,
    evaluated_at: new Date().toISOString(),
    bundle_name: bundleName,
    bundle_sha256: bundle.integrity_sha256,
    threshold,
    zero_refit_verified: zeroRefitVerified,
    label_leakage_audit: {
      stripped_fields: FORBIDDEN_PAYLOAD_KEYS,
      leaked_keys_detected: leakedKeysDetected,
      passed: leakedKeysDetected === 0,
    },
    heldout_benign_distribution: benignStats,
    experiment1_isolated_vs_window,
    experiment1b_window_size_ablation,
    context_amplification_check: contextAmplification,
    experiment2_tiers,
    experiment2_techniques,
    experiment3_supervised_comparison,
    experiment4_llm_attribution_sample,
    honest_limitations: {
      technique_misses: techniqueMisses,
      recon_stress_summary: reconStressSummary,
    },
  };
}

function mdTable(headers: string[], rows: Array<Array<string | number>>): string {
  const head = `| ${headers.join(' | ')} |`;
  const sep = `| ${headers.map(() => '---').join(' | ')} |`;
  const body = rows.map((r) => `| ${r.join(' | ')} |`).join('\n');
  return [head, sep, body].join('\n');
}

export function renderBenchmarkMarkdown(report: EvaluationReport): string {
  const lines: string[] = [];
  lines.push(`# AI-EDR Linux Benchmark Report (${report.provenance})`);
  lines.push('');
  lines.push(`> **Data Provenance:** \`${report.provenance}\`  `);
  lines.push(`> **Active Frozen Bundle:** \`${report.bundle_name}\` (SHA-256: \`${report.bundle_sha256.slice(0, 16)}…\`)  `);
  lines.push(`> **Evaluated At:** ${report.evaluated_at}  `);
  lines.push(`> **Decision Threshold:** ${report.threshold.toFixed(2)}  `);
  lines.push(`> **Zero-Refit Verified:** ${report.zero_refit_verified ? 'YES' : 'NO'}  `);
  lines.push(
    `> **Label Leakage Audit:** ${report.label_leakage_audit.passed ? 'PASSED' : 'FAILED'} (${report.label_leakage_audit.leaked_keys_detected} leaked keys)`
  );
  lines.push('');

  lines.push('## Held-Out Benign Score Distribution');
  const b = report.heldout_benign_distribution;
  lines.push(
    mdTable(
      ['Events', 'Min', 'Median', 'P90', 'P95', 'P99', 'Max', '% < 0.20', 'FPR @ 0.50'],
      [[b.count, b.min.toFixed(4), b.median.toFixed(4), b.p90.toFixed(4), b.p95.toFixed(4), b.p99.toFixed(4), b.max.toFixed(4), `${b.pct_under_020}%`, b.fpr_at_050.toFixed(4)]]
    )
  );
  lines.push('');

  lines.push('## Experiment 1: Isolated Commands vs. Sliding Sequence Windows');
  lines.push(
    mdTable(
      ['Mode', 'Precision', 'Recall', 'F1-Score', 'FPR', 'Latency/Ev (ms)'],
      report.experiment1_isolated_vs_window.map((r) => [
        r.Mode,
        r.Precision,
        r.Recall,
        r['F1-Score'],
        r.FPR,
        r['Latency/Ev (ms)'],
      ])
    )
  );
  lines.push('');

  lines.push('### Window Size Sensitivity Ablation (N = 3, 4, 5)');
  lines.push(
    mdTable(
      ['Window Size', 'Precision', 'Recall', 'F1-Score', 'FPR', 'Latency/Ev (ms)', 'Operational Trade-off'],
      report.experiment1b_window_size_ablation.map((r) => [
        r['Window Size'],
        r.Precision,
        r.Recall,
        r['F1-Score'],
        r.FPR,
        r['Latency/Ev (ms)'],
        r['Operational Trade-off'],
      ])
    )
  );
  lines.push('');

  if (report.context_amplification_check) {
    const c = report.context_amplification_check;
    lines.push('### Contextual Amplification Check (`id` in Isolation vs. Chain)');
    lines.push(
      `- Probe command: \`${c.probe_command}\` | Isolated median: **${c.isolated_median_score.toFixed(4)}** | In-chain peak: **${c.in_chain_peak_score.toFixed(4)}** | Delta: **${c.delta >= 0 ? '+' : ''}${c.delta.toFixed(4)}**`
    );
    lines.push(`- Observation: ${c.note}`);
    lines.push('');
  }

  lines.push('## Experiment 2: Performance Across Attack Complexity Tiers');
  lines.push(
    mdTable(
      ['Tier', 'Attacks', 'Benign Holdout', 'Precision', 'Recall', 'F1-Score', 'FPR', 'Mean TTD (cmds)', 'Mean TTD (sec)'],
      report.experiment2_tiers.map((r) => [
        r['Attack Evaluation Tier'],
        r['Attack Events'],
        r['Benign Test (Fold)'],
        r.Precision,
        r.Recall,
        r['F1-Score'],
        r['Tier FPR'],
        r['Mean TTD (cmds)'] ?? '—',
        r['Mean TTD (sec)'] ?? '—',
      ])
    )
  );
  lines.push('');

  lines.push('### Per-Technique GTFOBins Breakdown');
  lines.push(
    mdTable(
      ['Technique', 'Tier', 'MITRE ID', 'Events', 'Flagged', 'Recall', 'Peak Score', 'Mean Score', 'Status'],
      report.experiment2_techniques.map((r) => [
        r.Technique,
        r.Tier,
        r['MITRE ID'],
        r.Events,
        r.Flagged,
        r.Recall,
        r['Peak Score'],
        r['Mean Score'],
        r.Status,
      ])
    )
  );
  lines.push('');

  if (report.experiment3_supervised_comparison.length > 0) {
    lines.push('## Experiment 3: Unsupervised vs. Supervised Comparators (Stamp 2022)');
    lines.push(
      mdTable(
        ['Model Architecture', 'Precision', 'Recall', 'F1-Score', 'FPR', 'Evaluation Scope'],
        report.experiment3_supervised_comparison.map((r) => [
          r['Model Architecture'],
          r.Precision,
          r.Recall,
          r['F1-Score'],
          r.FPR,
          r['Evaluation Scope'],
        ])
      )
    );
    lines.push('');
  }

  if (report.experiment4_llm_attribution_sample.length > 0) {
    lines.push('## Experiment 4: Zero-Shot SOC Attribution Audit');
    lines.push(
      mdTable(
        ['Process', 'Command Sample', 'Ground Truth', 'Verdict', 'Attributed Technique', 'MITRE ID', 'Confidence'],
        report.experiment4_llm_attribution_sample.map((r) => [
          r.Process,
          `\`${r['Command Sample'].replace(/\|/g, '\\|')}\``,
          r['Ground Truth Technique'],
          r['LLM Verdict'],
          r['Attributed Technique'],
          r['MITRE ID'],
          r.Confidence,
        ])
      )
    );
    lines.push('');
  }

  lines.push('## Honest Limitations & Architectural Boundaries');
  if (report.honest_limitations.technique_misses.length === 0) {
    lines.push('- No primary Tier 1–3 techniques were completely missed on this run.');
  } else {
    for (const m of report.honest_limitations.technique_misses) {
      lines.push(
        `- **Missed Technique (${m.tier}) — ${m.technique}** (peak score ${m.peak_score.toFixed(4)}): ${m.diagnosis}`
      );
    }
  }
  if (report.honest_limitations.recon_stress_summary) {
    const rs = report.honest_limitations.recon_stress_summary;
    lines.push(
      `- **Low-Signal Recon Stress Test:** ${rs.flagged}/${rs.events} flagged (peak score ${rs.peak_score.toFixed(4)}). ${rs.baseline_note}`
    );
    if (rs.recon_ablation_recall !== undefined && rs.recon_ablation_benign_fpr !== undefined) {
      lines.push(
        `  - *Recon-Diversity Ablation:* Recall=${rs.recon_ablation_recall}, Held-Out Benign FPR=${rs.recon_ablation_benign_fpr}.`
      );
    }
  }

  return lines.join('\n') + '\n';
}
