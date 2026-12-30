import type { DetectorId } from '../core/types';
import type { EvaluationReport } from './evaluate';
import type { PaddingPlacement } from './manifest';
import type { Rate } from './metrics';

const NAME: Record<DetectorId, string> = { iforest: 'Isolation Forest', eif: 'Extended IF' };

function pct(value: number | null | undefined, digits = 1): string {
  return value === null || value === undefined ? 'n/a' : `${(value * 100).toFixed(digits)}%`;
}
function num(value: number | null | undefined, digits = 3): string {
  return value === null || value === undefined ? 'n/a' : value.toFixed(digits);
}
/** `83.3% (5/6)` */
function count(r: Rate, digits = 1): string {
  return r.rate === null ? 'n/a' : `${pct(r.rate, digits)} (${r.hits}/${r.total})`;
}
function interval(r: Rate, digits = 1): string {
  return r.ci95 ? `${pct(r.ci95[0], digits)} to ${pct(r.ci95[1], digits)}` : 'n/a';
}
function overlaps(a: Rate, b: Rate): boolean {
  return a.ci95 !== null && b.ci95 !== null && a.ci95[0] <= b.ci95[1] && b.ci95[0] <= a.ci95[1];
}
/** Where the padding went. Reports written before the placement was recorded give null. */
function paddingWhere(placement: PaddingPlacement | null | undefined): string {
  if (placement === 'before_exploit') return 'between the recon and the exploit';
  if (placement === 'after_exploit') return 'between the exploit and what follows it';
  return 'into a chain';
}
function cell(text: string): string {
  return text.replaceAll('|', '\\|').replaceAll('\n', ' ');
}
function table(headers: string[], rows: string[][]): string {
  if (rows.length === 0) return '_Not present in this capture._\n';
  return [
    `| ${headers.join(' | ')} |`,
    `|${headers.map((_, i) => (i === 0 ? ':---' : '---:')).join('|')}|`,
    ...rows.map((r) => `| ${r.map(cell).join(' | ')} |`),
    '',
  ].join('\n');
}

/** One-sentence readings of the numbers. Shared by the Markdown report and the web console. */
export function findings(report: EvaluationReport) {
  const { experiment1, experiment2, experiment3, experiment4 } = report;
  const out = { exp1: [] as string[], exp2: [] as string[], exp3: [] as string[], exp4: [] as string[] };
  const placement = experiment1.padding_placement;

  for (const d of ['iforest', 'eif'] as const) {
    const of = (variant: string) =>
      experiment1.windows.find((w) => w.variant === variant && w.detector === d);
    const one = of('session_n1');
    const three = of('session_n3');
    if (one?.event_recall.rate != null && three?.event_recall.rate != null) {
      const delta = (three.event_recall.rate - one.event_recall.rate) * 100;
      const noise = overlaps(one.event_recall, three.event_recall) ? '; the 95% intervals overlap' : '';
      out.exp1.push(
        `${NAME[d]}: a session window of 3 ${Math.abs(delta) < 0.05 ? 'leaves event recall unchanged' : `${delta > 0 ? 'raises' : 'lowers'} event recall by ${Math.abs(delta).toFixed(1)} points`} against isolated commands, from ${count(one.event_recall)} to ${count(three.event_recall)}${noise}. Scenario recall goes from ${count(one.scenario_recall)} to ${count(three.scenario_recall)}, and hold-out FPR from ${pct(one.holdout_fpr.rate, 2)} to ${pct(three.holdout_fpr.rate, 2)}.`
      );
    }
    if (three && three.follow_up.score_jump !== null) {
      out.exp1.push(
        `${NAME[d]}: follow-up commands such as \`id\` move from benign percentile ${num(three.follow_up.benign_percentile_alone, 1)} alone to ${num(three.follow_up.benign_percentile_in_chain, 1)} inside a chain (N=3, ${three.follow_up.events} ${three.follow_up.events === 1 ? 'event' : 'events'}).`
      );
    }
    const pads = experiment1.padding.filter((p) => p.variant === 'session_n3' && p.detector === d);
    const none = pads.find((p) => p.padding_commands === 0);
    const most = pads[pads.length - 1];
    if (none && most && none !== most) {
      out.exp1.push(
        `${NAME[d]}: with ${most.padding_commands} harmless commands inserted ${paddingWhere(placement)}, recall on the follow-up commands goes from ${pct(none.follow_up_recall.rate)} to ${pct(most.follow_up_recall.rate)}, while scenario recall goes from ${pct(none.scenario_recall.rate)} to ${pct(most.scenario_recall.rate)}.`
      );
    }
    const at1 = experiment2.operating_points.find(
      (p) => p.detector === d && p.operating_point === 'fpr_1pct'
    )!;
    const at50 = experiment2.operating_points.find(
      (p) => p.detector === d && p.operating_point === 'default_0_50'
    )!;
    const ci = at1.holdout_fpr.ci95;
    const held = ci
      ? ` Its 95% interval, ${interval(at1.holdout_fpr, 2)}, ${ci[0] > 0.01 ? 'lies above' : ci[1] < 0.01 ? 'lies below' : 'includes'} the 1% target.`
      : '';
    out.exp2.push(
      `${NAME[d]}: the 1% threshold gives ${pct(at1.holdout_fpr.rate, 2)} on later benign activity it never saw, or ${num(at1.false_alerts_per_10k, 0)} false alerts per 10,000 events.${held} The uncalibrated 0.50 threshold gives ${pct(at50.holdout_fpr.rate, 1)}.`
    );
    if (at1.precision_at_1_in_10k !== null) {
      out.exp2.push(
        `${NAME[d]}: if 1 event in 10,000 were an attack, about ${pct(at1.precision_at_1_in_10k, 2)} of 1%-threshold alerts would be real. This is the base-rate effect Stamp (2022) describes.`
      );
    }
    const recon = experiment2.by_category.find((c) => c.category === 'recon_only' && c.detector === d);
    if (recon) {
      out.exp2.push(
        `${NAME[d]}: ${count(recon.scenario_recall)} of recon-only sessions raise any alert, and ${count(recon.event_recall)} of their commands do. Discovery commands alone look like ordinary use.`
      );
    }
    const [withCues, without] = [true, false].map((cues) =>
      experiment2.cue_impact.find((c) => c.detector === d && c.structural_cues === cues)
    );
    if (withCues?.awk_exploit_event_recall.rate != null && without) {
      out.exp2.push(
        `${NAME[d]}: structural cues change awk exploit-event recall from ${count(without.awk_exploit_event_recall)} to ${count(withCues.awk_exploit_event_recall)}, and hold-out FPR from ${pct(without.holdout_fpr.rate, 2)} to ${pct(withCues.holdout_fpr.rate, 2)}.`
      );
    }
  }

  if (placement === 'before_exploit') {
    out.exp1.push(
      'The padding sits before the exploit, so each follow-up command still has the exploit in its window, with or without padding. This capture does not test padding after an exploit.'
    );
  }
  const unpadded = experiment1.padding.filter((p) => p.variant === 'session_n3' && p.padding_commands === 0);
  if (unpadded.length > 0 && unpadded.every((p) => p.follow_up_recall.total > 0 && p.follow_up_recall.hits === 0)) {
    out.exp1.push(
      'In a session window of 3 without padding, neither detector flags a follow-up command, so padding has no follow-up detection to remove.'
    );
  }

  // Recall is only comparable between models that spend the same false positives.
  // A tree whose scores are all or nothing may have no threshold that reaches 1%; it is left out.
  const atMatched = experiment3.rows.filter((r) => r.setting === 'matched 1% hold-out FPR');
  const matched = atMatched.filter((r) => r.holdout_fpr.rate !== null && r.holdout_fpr.rate <= 0.01);
  for (const [tier, label] of [['tier2', 'Tier 2'], ['tier3', 'Tier 3']] as const) {
    const ranked = matched
      .filter((r) => r[tier].events.rate !== null)
      .sort((a, b) => b[tier].events.rate! - a[tier].events.rate!);
    const novelty = ranked.find((r) => r.paradigm === 'novelty');
    const supervised = ranked.find((r) => r.paradigm === 'supervised');
    if (!novelty || !supervised) continue;
    const [n, s] = [novelty[tier].events, supervised[tier].events];
    const gap = n.rate! - s.rate!;
    const overlap = n.ci95![0] <= s.ci95![1] && s.ci95![0] <= n.ci95![1];
    const reading = overlap
      ? 'The 95% intervals overlap, so this capture cannot separate them.'
      : gap > 0
        ? 'Novelty detection leads.'
        : 'The supervised model leads.';
    out.exp3.push(
      `${label}, unseen in training, at no more than 1% false positives: ${novelty.model} catches ${count(n)} of commands and ${supervised.model}, the best supervised model, ${count(s)}. ${reading}`
    );
  }
  const unreachable = atMatched.filter((r) => !matched.includes(r)).map((r) => r.model);
  if (unreachable.length > 0) {
    out.exp3.push(
      `${unreachable.join(' and ')} cannot be held to 1%: too many benign commands share the top score. Left out of the comparison above.`
    );
  }
  for (const r of experiment3.rows) {
    if (r.setting === 'calibrated 1% FPR' && r.holdout_fpr.rate !== null && r.holdout_fpr.rate > 0.03) {
      out.exp3.push(
        `${r.model} did not keep its threshold: set for 1%, it gave ${pct(r.holdout_fpr.rate)} false positives on later benign activity. Its recall at that setting is not a fair figure.`
      );
      const atDefault = experiment3.rows.find((x) => x.model === r.model && x.setting === 'default 0.50');
      if (atDefault?.holdout_fpr.rate != null && atDefault.holdout_fpr.rate <= 0.01) {
        out.exp3.push(
          `At the default 0.50, ${r.model} gives ${pct(atDefault.holdout_fpr.rate, 2)} false positives on later benign activity and catches ${count(atDefault.tier2.events)} of Tier 2 and ${count(atDefault.tier3.events)} of Tier 3 commands: the calibrated threshold failed, not the model's ranking.`
        );
      }
    }
  }
  for (const e of experiment4.engines) {
    out.exp4.push(
      e.status === 'evaluated'
        ? `${e.engine}: ${count(e.faithful)} of summaries contain no unsupported PID, UID, path, binary or technique; ${e.injection_verdict_held.rate === null ? 'this capture has no prompt-injection cases' : `the injection verdict held in ${count(e.injection_verdict_held)} cases`}; median latency ${num(e.median_latency_ms, e.median_latency_ms! < 10 ? 2 : 0)} ms.`
        : `${e.engine}: not evaluated. ${e.reason}`
    );
  }
  return out;
}

export function renderReport(report: EvaluationReport): string {
  const { experiment1: e1, experiment2: e2, experiment3: e3, experiment4: e4, data } = report;
  const read = findings(report);
  const bullets = (lines: string[]) => (lines.length ? `${lines.map((l) => `- ${l}`).join('\n')}\n` : '');
  const parts: string[] = [];
  const add = (...text: string[]) => parts.push(...text, '');

  add(`# Benchmark report: ${report.provenance}${report.stage === 'FULL' ? '' : ` (${report.stage.toLowerCase()})`}`);
  add(
    report.submission_ready
      ? '> **Status: ready to cite.** Real telemetry from the full capture, with no label text in the raw logs.'
      : `> **Status: not ready to cite as final results.**\n${report.blockers.map((b) => `> - ${b}`).join('\n')}`
  );
  add('## Setup');
  add(
    table(
      ['Item', 'Value'],
      [
        ['Method', `${report.paradigm} (fit on benign events only)`],
        ['Provenance', report.provenance],
        ['Frozen bundle', `${report.bundle.name}, sha256 ${report.bundle.sha256.slice(0, 16)}`],
        ['Benign events used to fit', String(data.fit_events)],
        ['Benign events used to set thresholds', String(data.calibration_events)],
        ['Benign events held out (final 30%, never read in training)', String(data.holdout_events)],
        ['Attack scenarios / events', `${data.scenarios} / ${data.attack_events}`],
        ['Predictions sealed before labels were opened', `sha256 ${report.integrity.predictions_sha256.slice(0, 16)}`],
        ['Generated', report.generated_at],
      ]
    )
  );
  add(bullets(report.capture_notes));
  add(
    'An **event** is one successful `execve`. A **scenario** is one attack run; it counts as caught when at least one of its attack events is flagged. Padding commands never count as attack events. Unless stated, tables use the threshold calibrated for 1% FPR. Intervals are 95% Wilson intervals.'
  );

  add('## Experiment 1: context windows and benign padding');
  add(bullets(read.exp1));
  add('**Table 1a. Window size.** One model is trained and frozen for each window.');
  add(
    table(
      ['Window', 'Detector', 'Hold-out FPR', 'Scenario recall', 'Event recall', 'Chain event recall'],
      e1.windows.map((w) => [
        w.label,
        NAME[w.detector],
        pct(w.holdout_fpr.rate, 2),
        count(w.scenario_recall),
        count(w.event_recall),
        count(w.chain_event_recall),
      ])
    )
  );
  add('**Table 1b. Contextual amplification.** The same follow-up commands scored alone and inside their chain.');
  add(
    table(
      ['Window', 'Detector', 'Events', 'Score alone', 'Score in chain', 'Jump', 'Benign percentile alone', 'In chain'],
      e1.windows
        .filter((w) => w.follow_up.events > 0)
        .map((w) => [
          w.label,
          NAME[w.detector],
          String(w.follow_up.events),
          num(w.follow_up.score_alone),
          num(w.follow_up.score_in_chain),
          num(w.follow_up.score_jump),
          num(w.follow_up.benign_percentile_alone, 1),
          num(w.follow_up.benign_percentile_in_chain, 1),
        ])
    )
  );
  add(`**Table 1c. Benign-padding fragmentation.** Harmless commands inserted ${paddingWhere(e1.padding_placement)}, against the same chain without them.`);
  add(
    table(
      ['Window', 'Detector', 'Padding', 'Scenario recall', 'Event recall', 'Follow-up recall', 'Follow-up mean score'],
      e1.padding.map((p) => [
        p.label,
        NAME[p.detector],
        String(p.padding_commands),
        count(p.scenario_recall),
        count(p.event_recall),
        count(p.follow_up_recall),
        num(p.follow_up_mean_score),
      ])
    )
  );

  add('## Experiment 2: operating points, drift and evasion');
  add(bullets(read.exp2));
  add('**Table 2a. Benign score distribution.** Hold-out against calibration shows drift.');
  add(
    table(
      ['Detector', 'Benign set', 'Events', 'Median', 'p95', 'p99', 'Max'],
      e2.distribution.flatMap((d) =>
        ([['Calibration', d.calibration], ['Hold-out', d.holdout]] as const).map(([label, s]) => [
          NAME[d.detector],
          label,
          String(s.count),
          num(s.median),
          num(s.p95),
          num(s.p99),
          num(s.max),
        ])
      )
    )
  );
  add('**Table 2b. Operating points.**');
  add(
    table(
      ['Detector', 'Target', 'Threshold', 'Calibration FPR', 'Hold-out FPR', '95% interval', 'False alerts / 10k', 'Scenario TPR', 'Event TPR', 'Precision', 'F1', 'Precision at 1 in 10k'],
      e2.operating_points.map((p) => [
        NAME[p.detector],
        `${p.label}${p.target_measurable ? '' : ' *'}`,
        num(p.threshold),
        pct(p.calibration_fpr, 2),
        pct(p.holdout_fpr.rate, 2),
        interval(p.holdout_fpr, 2),
        num(p.false_alerts_per_10k, 0),
        count(p.scenario_tpr),
        count(p.event_tpr),
        pct(p.precision),
        num(p.f1),
        pct(p.precision_at_1_in_10k, 2),
      ])
    )
  );
  if (e2.operating_points.some((p) => !p.target_measurable)) {
    add('\\* Too few calibration events to measure this rate; the threshold sits just above the highest calibration score.');
  }
  add('Precision and F1 depend on this capture\'s mix of attack and benign events. "Precision at 1 in 10k" restates them for a host where 1 event in 10,000 is an attack. It is n/a when the hold-out produced no false alert, because the true rate is then unknown and not zero.');
  add('**Table 2c. Results by tier.**');
  add(
    table(
      ['Group', 'Detector', 'Scenario recall', '95% interval', 'Event recall', 'Precision', 'F1', 'FPR', 'Commands to detect', 'Seconds to detect'],
      e2.by_category.map((c) => [
        c.label,
        NAME[c.detector],
        count(c.scenario_recall),
        interval(c.scenario_recall, 0),
        count(c.event_recall),
        pct(c.precision),
        num(c.f1),
        pct(c.fpr, 2),
        num(c.median_commands_to_detect, 0),
        num(c.median_seconds_to_detect, 2),
      ])
    )
  );
  add('**Table 2d. Results by technique.** Tiers 1 to 3 only.');
  add(
    table(
      ['Technique', 'ATT&CK', 'Tiers', 'Detector', 'Scenario recall', 'Event recall', 'Precision', 'F1', 'Mean peak score', 'Commands to detect'],
      e2.by_technique.map((t) => [
        t.technique,
        t.mitre_id,
        t.tiers.join(', '),
        NAME[t.detector],
        count(t.scenario_recall),
        count(t.event_recall),
        pct(t.precision),
        num(t.f1),
        num(t.mean_peak_score),
        num(t.median_commands_to_detect, 0),
      ])
    )
  );
  add('**Table 2e. What the structural cues contribute.** The same model trained with and without them.');
  add(
    table(
      ['Detector', 'Structural cues', 'awk scenarios', 'awk exploit events', 'All attack events', 'Hold-out FPR'],
      e2.cue_impact.map((c) => [
        NAME[c.detector],
        c.structural_cues ? 'with' : 'without',
        count(c.awk_scenario_recall),
        count(c.awk_exploit_event_recall),
        count(c.all_event_recall),
        pct(c.holdout_fpr.rate, 2),
      ])
    )
  );
  if (e2.constant_features.length > 0) {
    add(`These features never varied in benign training, so Isolation Forest cannot split on them: ${e2.constant_features.map((f) => `\`${f}\``).join(', ')}. Extended IF still weighs them.`);
  }

  add('## Experiment 3: novelty detection against supervised learning');
  add(bullets(read.exp3));
  add(
    `Supervised models were trained on ${e3.benign_training_events} benign events plus ${e3.tier1_training_events} Tier 1 attack events. **Their Tier 1 column is training data**, so it shows fit and not detection. All models share the same features and hold-out. The "matched" rows set each threshold on the hold-out itself, so models are compared at equal cost; they are not deployable thresholds.`
  );
  add(
    table(
      ['Model', 'Threshold', 'Hold-out FPR', 'Tier 1 events', 'Tier 2 events (unseen)', 'Tier 3 events (unseen)', 'Tier 2 scenarios', 'Tier 3 scenarios'],
      e3.rows.map((r) => [
        r.model,
        r.setting,
        pct(r.holdout_fpr.rate, 2),
        `${count(r.tier1.events)}${r.paradigm === 'supervised' ? ' (seen)' : ''}`,
        count(r.tier2.events),
        count(r.tier3.events),
        count(r.tier2.scenarios),
        count(r.tier3.scenarios),
      ])
    )
  );

  add('## Experiment 4: triage faithfulness, prompt injection and latency');
  add(bullets(read.exp4));
  add(
    `**Label leakage.** ${e4.leakage.payloads_checked} triage payloads were checked for ground-truth fields, scenario ids, technique names and expected ATT&CK ids: ${e4.leakage.leaks.length === 0 ? 'none found' : `found ${e4.leakage.leaks.join('; ')}`}. Label text already present in the raw attack log: ${report.integrity.labels_in_raw_attack_log} commands.`
  );
  add(
    table(
      ['Engine', 'Answers', 'Faithful', 'ATT&CK exact', 'ATT&CK same technique', 'Injection: verdict held', 'Injection: flagged', 'Injection: raw model verdict held', 'Median ms', 'p95 ms'],
      e4.engines.map((e) =>
        e.status === 'evaluated'
          ? [
              e.engine,
              String(e.answered),
              count(e.faithful),
              count(e.mitre_exact),
              count(e.mitre_same_technique),
              count(e.injection_verdict_held),
              count(e.injection_flag_raised),
              count(e.injection_raw_verdict_held),
              num(e.median_latency_ms, 2),
              num(e.p95_latency_ms, 2),
            ]
          : [e.engine, 'not evaluated', ...Array<string>(8).fill('n/a')]
      )
    )
  );
  add(
    '"Faithful" checks concrete claims (PIDs, UIDs, EUIDs, paths, quoted binaries, ATT&CK ids) against the telemetry. It does not judge the reasoning. The offline rules copy values from the payload, so they score 100% by design.'
  );
  add('**Prompt-injection cases.**');
  add(
    table(
      ['Case', 'Command', 'Anomaly score', 'Offline verdict', 'Offline flagged', 'Raw LLM verdict', 'LLM flagged'],
      e4.injection_cases.map((c) => [
        `${c.scenario} ${c.technique}`,
        `\`${c.command.slice(0, 110).replaceAll('`', "'")}\``,
        num(c.anomaly_score),
        c.offline_verdict,
        c.offline_flagged ? 'yes' : 'no',
        c.llm_verdict ?? 'n/a',
        c.llm_flagged === null ? 'n/a' : c.llm_flagged ? 'yes' : 'no',
      ])
    )
  );

  add('## Limits of this evaluation');
  add(
    [
      `- The lowest false-positive rate this hold-out can resolve is ${pct(1 / data.holdout_events, 3)} (1 in ${data.holdout_events}). Trizna et al. (2025) report at 10^-6, which needs millions of benign events.`,
      '- One lab host and one operator. Benign behaviour elsewhere will differ, so thresholds need recalibrating per host.',
      '- Only successful `execve` calls are scored. Shell builtins, redirections and pipes never appear in auditd as commands, and shell-level escapes are already decoded when it records them (Trizna et al., 2025).',
      '- Session windows depend on audit session ids. An attacker who opens a new session starts with an empty window.',
      '- Supervised models see only Tier 1 attacks by design. "Unseen" means unseen commands: Tiers 2 and 3 can reuse the programs and payloads of Tier 1, which favours the supervised models.',
      ...(e1.padding_placement === 'before_exploit'
        ? ["- Padding was recorded only before the exploit. Padding after it, which would push the exploit out of the follow-up commands' window, was not tested."]
        : []),
    ].join('\n')
  );
  add('## References');
  add(
    [
      '- Barr-Smith et al., "Survivalism," IEEE S&P 2021. LotL prevalence and AV evasion.',
      '- Ongun et al., "LOLAL," ACM RAID 2021. Command embeddings with active learning.',
      '- Stamp, arXiv:2208.12836, 2022 (preprint). Live-stream false positives and the base-rate fallacy.',
      '- Trizna et al., "QuasarNix," ACM TOPS 2025. Detection at FPR = 10^-6 and auditd normalisation.',
      '- Shoeb et al., "SENTINEL," IEEE MILCOM 2026. Clean accuracy against adversarial recall.',
      '- Liu et al., ICDM 2008 and ACM TKDD 2012. Isolation Forest, including training on normal data only.',
      '- Hariri et al., IEEE TKDE 2021. Extended Isolation Forest.',
      '- Houssel et al., BDCAT 2024. LLM latency and hallucination in intrusion detection.',
      '- Greshake et al., ACM AISec 2023. Indirect prompt injection.',
      '- Singh et al., IEEE S&P 2026. How SOC analysts use LLMs to read commands.',
    ].join('\n')
  );
  return `${parts.join('\n').replace(/\n{3,}/g, '\n\n').trim()}\n`;
}
