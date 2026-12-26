import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  normalizeSyntheticEvents,
  parseAuditdLog,
  parseSysmonRecords,
} from './telemetry';
import {
  TelemetryFeatureExtractor,
  countInlineSubshellExecHits,
  shannonEntropy,
  specialCharRatio,
} from './featureExtractor';
import { AnomalyDetector } from './isolationForest';
import {
  loadFrozenBundle,
  saveFrozenBundle,
  trainAndFreezeBundle,
  verifyBundleIntegrity,
} from './bundle';
import { explainAnomalyOffline } from './explainer';
import { extractExecutionChain } from './executionChain';
import {
  smoteOversample,
  SupervisedDecisionTree,
  SupervisedRandomForest,
} from './supervised';
import { renderBenchmarkMarkdown, runEvaluationSuite } from './evaluator';
import type { ScoredEvent } from './types';

test('shannonEntropy, specialCharRatio, and inline subshell-exec structural cues', () => {
  assert.equal(shannonEntropy(''), 0);
  assert.equal(shannonEntropy('aaaa'), 0);
  assert.ok(shannonEntropy('abcd') > 1.99 && shannonEntropy('abcd') < 2.01);
  assert.ok(specialCharRatio('sudo find . -exec /bin/sh ;') > 0.05);
  assert.equal(specialCharRatio('plainword'), 0);

  assert.ok(countInlineSubshellExecHits('sudo awk \'BEGIN {system("id")}\'') >= 2);
  assert.ok(countInlineSubshellExecHits('sudo vim -es -c \':!id\' -c \':q!\'') >= 1);
  assert.ok(countInlineSubshellExecHits('sudo python3 -c "import os; os.system(\'id\')"') >= 2);
  assert.equal(countInlineSubshellExecHits('ls -la /var/log'), 0);
});

test('parseAuditdLog decodes hex EXECVE args, resolves parent comm, and sorts chronologically', () => {
  const hexArg = Buffer.from('BEGIN {system("id")}', 'utf8').toString('hex').toUpperCase();
  const sampleLog = [
    'type=SYSCALL msg=audit(1792752995.200:457): arch=c000003e syscall=59 success=yes ppid=4100 pid=4200 auid=1000 uid=1000 gid=1000 euid=0 ses=7 comm="awk" exe="/usr/bin/awk" key="process_exec"',
    `type=EXECVE msg=audit(1792752995.200:457): argc=3 a0="sudo" a1="awk" a2=${hexArg}`,
    'type=SYSCALL msg=audit(1792752993.123:456): arch=c000003e syscall=59 success=yes ppid=2405 pid=4100 auid=1000 uid=1000 gid=1000 euid=1000 ses=7 comm="bash" exe="/usr/bin/bash" key="process_exec"',
    'type=EXECVE msg=audit(1792752993.123:456): argc=1 a0="bash"',
    'type=CWD msg=audit(1792752993.123:456): cwd="/home/ubuntu"',
    'type=PATH msg=audit(1792752993.123:456): item=0 name="/etc/sudoers"',
  ].join('\n');

  const events = parseAuditdLog(sampleLog);
  assert.equal(events.length, 2);
  assert.equal(events[0].process_name, 'bash');
  assert.equal(events[0].parent_process_name, 'unknown');
  assert.equal(events[1].process_name, 'awk');
  assert.equal(events[1].parent_process_name, 'bash');
  assert.equal(events[1].command_line, 'sudo awk BEGIN {system("id")}');
  assert.equal(events[1].euid, 0);
  assert.equal(events[1].uid, 1000);
  assert.equal(events[1].session_id, 'audit_ses_7');
  assert.deepEqual(events[0].file_touches, ['/etc/sudoers']);
});

test('parseSysmonRecords normalizes legacy Windows Sysmon JSON records', () => {
  const raw = JSON.parse(fs.readFileSync(path.resolve('data/sysmon.json'), 'utf8'));
  const events = parseSysmonRecords(raw.slice(0, 10));
  assert.equal(events.length, 10);
  assert.equal(events[0].os_type, 'windows');
  assert.equal(events[0].source, 'sysmon');
  assert.ok(events[0].process_name.endsWith('.exe'));
});

test('TelemetryFeatureExtractor uses TruncatedSVD and separates benign baseline from attacks', () => {
  const benignRaw = JSON.parse(
    fs.readFileSync(path.resolve('data/benign_telemetry.json'), 'utf8')
  );
  const tier1Raw = JSON.parse(
    fs.readFileSync(path.resolve('data/attack_tier1.json'), 'utf8')
  );
  const tier2Raw = JSON.parse(
    fs.readFileSync(path.resolve('data/attack_tier2.json'), 'utf8')
  );

  const benignEvents = normalizeSyntheticEvents(benignRaw);
  const tier1Events = normalizeSyntheticEvents(tier1Raw);
  const tier2Events = normalizeSyntheticEvents(tier2Raw);

  const extractor = new TelemetryFeatureExtractor(3);
  extractor.fit(benignEvents);
  assert.equal(extractor.nlpMethod, 'truncated_svd_power_iter');

  const { X: XBenign, featureNames } = extractor.transform(benignEvents, 'window');
  assert.equal(featureNames.length, 46);
  assert.ok(featureNames.includes('inline_subshell_exec_density'));
  assert.ok(featureNames.includes('win_max_inline_exec_density'));
  assert.ok(featureNames.includes('win_cum_inline_exec_density'));

  const detector = new AnomalyDetector(0.025, 150, 42);
  detector.fitUnsupervised(XBenign, featureNames);

  const benignPred = detector.predictAnomaly(XBenign.slice(0, 200));
  const benignFpr =
    benignPred.scores.filter((s) => s >= 0.5).length / benignPred.scores.length;

  const { X: XTier1 } = extractor.transform(tier1Events, 'window');
  const tier1Pred = detector.predictAnomaly(XTier1);
  const tier1Recall =
    tier1Pred.scores.filter((s) => s >= 0.5).length / tier1Pred.scores.length;

  const { X: XTier2 } = extractor.transform(tier2Events, 'window');
  const tier2Pred = detector.predictAnomaly(XTier2);
  const tier2Recall =
    tier2Pred.scores.filter((s) => s >= 0.5).length / tier2Pred.scores.length;

  assert.ok(benignFpr < 0.08, `Expected benign FPR < 0.08, got ${benignFpr}`);
  assert.ok(tier1Recall > 0.75, `Expected Tier 1 recall > 0.75, got ${tier1Recall}`);
  assert.ok(tier2Recall > 0.65, `Expected Tier 2 recall > 0.65, got ${tier2Recall}`);
});

test('Frozen bundle enforces zero-refit, round-trip determinism, and SHA-256 tamper detection', () => {
  const benignRaw = JSON.parse(
    fs.readFileSync(path.resolve('data/benign_telemetry.json'), 'utf8')
  );
  const linuxBenign = normalizeSyntheticEvents(benignRaw).filter(
    (e) => e.os_type === 'linux'
  );
  const trainSlice = linuxBenign.slice(0, 200);
  const testSlice = linuxBenign.slice(200, 230);

  const { bundle, extractor, detector } = trainAndFreezeBundle(trainSlice, {
    provenance: 'SYNTHETIC',
    trainingSource: 'unit-test',
    windowSize: 3,
    nEstimators: 40,
    contamination: 0.025,
    randomState: 42,
  });

  assert.equal(verifyBundleIntegrity(bundle), true);
  assert.throws(() => extractor.fit(trainSlice), /Zero-refit violation/);
  assert.throws(() => detector.fitUnsupervised([[0]], ['a']), /Zero-refit violation/);

  const beforeScores = detector.predictAnomaly(extractor.transform(testSlice, 'window').X).scores;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ai-edr-bundle-test-'));
  const bundleFile = path.join(tmpDir, 'test_bundle.json');
  try {
    saveFrozenBundle(bundle, bundleFile);
    const reloaded = loadFrozenBundle(bundleFile);
    const afterScores = reloaded.detector.predictAnomaly(
      reloaded.extractor.transform(testSlice, 'window').X
    ).scores;

    assert.equal(reloaded.extractor.fitCallCount, 0);
    assert.equal(reloaded.detector.fitCallCount, 0);
    assert.deepEqual(afterScores, beforeScores);

    // Tamper check
    const tampered = JSON.parse(fs.readFileSync(bundleFile, 'utf-8'));
    tampered.training_event_count = 999999;
    fs.writeFileSync(bundleFile, JSON.stringify(tampered), 'utf-8');
    assert.throws(() => loadFrozenBundle(bundleFile), /integrity check failed/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('buildAnomalyPayload strips all ground-truth fields before SOC attribution', () => {
  const benignRaw = JSON.parse(
    fs.readFileSync(path.resolve('data/benign_telemetry.json'), 'utf8')
  );
  const events = normalizeSyntheticEvents(benignRaw).slice(0, 60);
  const extractor = new TelemetryFeatureExtractor(3).fit(events);
  const { X, featureNames, metadataList } = extractor.transform(events, 'window');
  const detector = new AnomalyDetector(0.025, 30, 42).fitUnsupervised(X, featureNames);

  const payload = detector.buildAnomalyPayload(X[0], metadataList[0], 0.88);
  const keys = Object.keys(payload);
  for (const forbidden of ['label', 'tier', 'technique', 'mitre_technique_id', 'source_provenance']) {
    assert.equal(keys.includes(forbidden), false, `Payload leaked forbidden field: ${forbidden}`);
  }
});

test('explainAnomalyOffline maps expanded Linux GTFOBins, Aliasing, and Chained attacks', () => {
  const basePayload = {
    event_id: 'e1',
    timestamp: '2026-10-20T12:00:00Z',
    os_type: 'linux',
    process_name: 'find',
    parent_process_name: 'bash',
    command_line: 'sudo find . -exec /bin/sh -p \\; -quit',
    session_id: 's1',
    anomaly_score: 0.92,
    flagged_by_engine: 'IsolationForest_v1.0',
    top_feature_deviations: [{ feature: 'sudo_invoked', observed_value: 1, baseline_mean: 0.05, z_score: 4.2 }],
    sliding_window_commands: [],
  };

  assert.equal(explainAnomalyOffline(basePayload).mitre_id, 'T1548.003');
  assert.equal(
    explainAnomalyOffline({
      ...basePayload,
      process_name: 'perl',
      command_line: 'sudo perl -e \'exec "/bin/sh"\'',
    }).mitre_id,
    'T1548.003'
  );
  assert.equal(
    explainAnomalyOffline({
      ...basePayload,
      process_name: 'chmod',
      command_line: 'chmod u+s /tmp/suid_lab_probe',
      top_feature_deviations: [],
    }).mitre_id,
    'T1548.001'
  );
  assert.equal(
    explainAnomalyOffline({
      ...basePayload,
      process_name: 'curl',
      command_line: 'curl -s -o /tmp/tool.sh http://127.0.0.1:8000/test',
      top_feature_deviations: [],
    }).mitre_id,
    'T1105'
  );
  assert.equal(
    explainAnomalyOffline({
      ...basePayload,
      process_name: 'ls',
      command_line: 'ls -la /var/log',
      anomaly_score: 0.12,
      top_feature_deviations: [],
    }).verdict,
    'False Positive'
  );
});

test('SMOTE, SupervisedDecisionTree, and SupervisedRandomForest learn separable contrast classes', () => {
  const X: number[][] = [];
  const y: number[] = [];
  for (let i = 0; i < 40; i++) {
    X.push([0.1 + (i % 5) * 0.02, 0.2]);
    y.push(0);
  }
  for (let i = 0; i < 6; i++) {
    X.push([4.0 + i * 0.05, 3.8]);
    y.push(1);
  }
  const balanced = smoteOversample(X, y, 3, 42, 0.5);
  assert.ok(balanced.X.length > X.length);

  const dt = new SupervisedDecisionTree(5, 42).fit(balanced.X, balanced.y);
  const rf = new SupervisedRandomForest(15, 6, 42).fit(balanced.X, balanced.y);
  assert.deepEqual(dt.predict([[0.12, 0.2], [4.1, 3.8]]), [0, 1]);
  assert.deepEqual(rf.predict([[0.12, 0.2], [4.1, 3.8]]), [0, 1]);
});

test('runEvaluationSuite produces zero-refit verified report and markdown summary', () => {
  const benign = normalizeSyntheticEvents(
    JSON.parse(fs.readFileSync(path.resolve('data/benign_telemetry.json'), 'utf8'))
  )
    .filter((e) => e.os_type === 'linux')
    .slice(0, 160);
  const tier1 = normalizeSyntheticEvents(
    JSON.parse(fs.readFileSync(path.resolve('data/attack_tier1.json'), 'utf8'))
  )
    .filter((e) => e.os_type === 'linux')
    .slice(0, 16);
  const tier2 = normalizeSyntheticEvents(
    JSON.parse(fs.readFileSync(path.resolve('data/attack_tier2.json'), 'utf8'))
  )
    .filter((e) => e.os_type === 'linux')
    .slice(0, 16);

  const train = benign.slice(0, 120);
  const holdout = benign.slice(120);
  const { bundle, extractor, detector } = trainAndFreezeBundle(train, {
    provenance: 'SYNTHETIC',
    trainingSource: 'unit-test',
    windowSize: 3,
    nEstimators: 30,
  });

  const report = runEvaluationSuite({
    bundle,
    bundleName: 'test_bundle.json',
    extractor,
    detector,
    benignTrainEvents: train,
    benignHoldoutEvents: holdout,
    attackGroups: [
      { events: tier1, tier: 'tier1', technique: 'GTFOBins Tier 1', mitre_id: 'T1548.003', is_attack: true },
      { events: tier2, tier: 'tier2', technique: 'GTFOBins Tier 2', mitre_id: 'T1059 / T1087', is_attack: true },
    ],
    threshold: 0.5,
    provenance: 'SYNTHETIC',
  });

  assert.equal(report.zero_refit_verified, true);
  assert.equal(report.label_leakage_audit.passed, true);
  assert.equal(report.experiment2_tiers.length, 3);
  assert.ok(report.experiment3_supervised_comparison.length >= 3);

  const md = renderBenchmarkMarkdown(report);
  assert.ok(md.includes('SYNTHETIC'));
  assert.ok(md.includes('Zero-Refit Verified:** YES'));
});

test('extractExecutionChain returns window and session context with privilege escalation detection', () => {
  const makeEvent = (index: number, sessionId: string, uid: number, euid: number, score: number): ScoredEvent => ({
    event_id: `ev-${index}`,
    timestamp: `2026-10-20T12:00:0${index}Z`,
    source: 'auditd',
    source_provenance: 'synthetic',
    os_type: 'linux',
    host: 'srv-1',
    session_id: sessionId,
    process_name: index === 2 ? 'sudo' : 'bash',
    process_path: '/usr/bin/bash',
    process_id: 1000 + index,
    parent_process_name: 'sshd',
    parent_process_path: '/usr/sbin/sshd',
    parent_process_id: 500,
    command_line: index === 2 ? 'sudo find . -exec /bin/sh' : 'ls -la',
    cwd: '/home/ubuntu',
    syscall: 'execve',
    success: 'yes',
    key: '',
    user: euid === 0 ? 'root' : 'ubuntu',
    uid,
    gid: 1000,
    euid,
    integrity_level: 'None',
    file_touches: [],
    label: 'unknown',
    tier: 0,
    technique: 'test',
    mitre_technique_id: 'None',
    raw_event: '',
    _index: index,
    _computed_score: score,
    _flagged: score >= 0.5,
    _top_deviations: [],
    _sliding_window_commands: [],
  });

  const events = [
    makeEvent(0, 'ses-A', 1000, 1000, 0.1),
    makeEvent(1, 'ses-B', 1000, 1000, 0.12),
    makeEvent(2, 'ses-A', 1000, 0, 0.91),
    makeEvent(3, 'ses-A', 0, 0, 0.78),
  ];

  const winRes = extractExecutionChain(events, 2, 'window', 2);
  assert.equal(winRes.items.length, 4);
  assert.equal(winRes.summary.has_priv_escalation, true);
  assert.ok(winRes.summary.score_delta > 0.7);

  const sesRes = extractExecutionChain(events, 2, 'session', 2);
  assert.equal(sesRes.items.length, 3);
  assert.ok(sesRes.items.every((it) => it.event.session_id === 'ses-A'));
});
