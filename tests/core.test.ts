import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AuditdCorrelator, parseAuditdLog } from '../src/core/auditd';
import { CommandBaseline, WindowTracker } from '../src/core/features';
import { averagePathLength, compileForest, fitForest } from '../src/core/forest';
import { createRng } from '../src/core/rng';
import { describeWindow } from '../src/core/window';
import { AWK_ESCAPE, benignSpecs, execLines, smallDetector, toEvents, toLog } from './helpers';

test('raw auditd records become one event per successful execve', () => {
  const log = toLog([
    { argv: ['sh', '-c', 'cat /etc/shadow | wc'], ses: 3, uid: 1000, euid: 0, pid: 50, ppid: 40 },
    { argv: ['/usr/local/bin/ls'], success: false },
  ]);
  const { events, stats } = parseAuditdLog(log);
  assert.equal(events.length, 1);
  assert.equal(stats.failed_execs, 1);
  assert.equal(events[0].command_line, 'sh -c cat /etc/shadow | wc', 'hex argument is decoded');
  assert.deepEqual([events[0].uid, events[0].euid, events[0].pid, events[0].ppid], [1000, 0, 50, 40]);
  assert.equal(events[0].session_id, 'audit_ses_3');
});

test('quoted values that look like hex stay literal, and enriched suffixes are ignored', () => {
  const lines = execLines({ argv: ['echo', 'DEADBEEF'] });
  lines[0] += '\x1dARCH=x86_64 SYSCALL=execve AUID="ubuntu" UID="root"';
  const { events } = parseAuditdLog(lines.join('\n'));
  assert.equal(events[0].command_line, 'echo DEADBEEF');
  assert.equal(events[0].uid, 1000);
});

test('a long argument split into chunks is joined back together', () => {
  const [syscall, , ...rest] = execLines({ argv: ['sh'] });
  const id = /msg=\S+/.exec(syscall)![0];
  const execve = [
    `type=EXECVE ${id} argc=2 a0="sh" a1_len=8 a1[0]=61206220`,
    `type=EXECVE ${id} a1[1]=63206421`,
  ];
  const { events } = parseAuditdLog([syscall, ...execve, ...rest].join('\n'));
  assert.equal(events[0].command_line, 'sh a b c d!');
});

test('events are the same however the log is cut into requests', () => {
  const log = toLog(benignSpecs(60));
  const whole = parseAuditdLog(log).events;
  const stream = new AuditdCorrelator();
  const events = log.split('\n').flatMap((line) => stream.push(line));
  assert.deepEqual([...events, ...stream.flush()], whole);
});

test('a session window never sees commands from another session', () => {
  const baseline = CommandBaseline.fit(toEvents(benignSpecs(200)));
  const alone = toEvents([1, 2, 3].map((n) => ({ argv: ['cat', `a${n}`], ses: 1 })));
  const other = toEvents([1, 2, 3].map((n) => ({ argv: ['rm', `b${n}`], ses: 2, euid: 0 })));

  const isolated = new WindowTracker(baseline, 3, 'session');
  const expected = alone.map((e) => isolated.push(e));
  const mixed = new WindowTracker(baseline, 3, 'session');
  const interleaved = alone.map((e, i) => {
    mixed.push(other[i]);
    return mixed.push(e);
  });
  assert.deepEqual(interleaved, expected);

  const flat = new WindowTracker(baseline, 3, 'host');
  flat.push(other[0]);
  assert.deepEqual(flat.push(alone[0]).window_commands, ['rm b1'], 'the flat ablation does mix');
});

test('the window shown to the analyst is the one that was scored', () => {
  const detector = smallDetector();
  const specs = [['one'], ['id'], ['whoami'], AWK_ESCAPE.argv].map((argv) => ({ ...AWK_ESCAPE, argv, ses: 7 }));
  const scored = toEvents(specs).map(detector.scorer());
  const last = scored[3];
  const view = describeWindow(detector, last);
  assert.deepEqual(view.steps.map((s) => s.binary), ['id', 'whoami', 'awk']);
  assert.deepEqual(view.steps.slice(0, -1).map((s) => s.command_line), last.window_commands);
  assert.deepEqual(view.steps.map((s) => s.exec_cues.length > 0), [false, false, true]);
  assert.deepEqual(view.alone, detector.scorer()(last.event).scores);
  assert.ok(view.pattern.some((f) => f.feature === 'win_max_exec_cues'));
  assert.ok(view.pattern.every((f) => f.value > f.benign_mean));

  const first = describeWindow(detector, scored[0]);
  assert.equal(first.steps.length, 1);
  assert.deepEqual(first.alone, scored[0].scores, 'with nothing before it, both scores are the same');
});

test('events without an audit session fall back to their parent process', () => {
  const baseline = CommandBaseline.fit(toEvents(benignSpecs(200)));
  const unset = 4294967295;
  const [a, b, c] = toEvents([
    { argv: ['one'], ses: unset, ppid: 100 },
    { argv: ['two'], ses: unset, ppid: 200 },
    { argv: ['three'], ses: unset, ppid: 100 },
  ]);
  const tracker = new WindowTracker(baseline, 3, 'session');
  tracker.push(a);
  assert.deepEqual(tracker.push(b).window_commands, []);
  assert.deepEqual(tracker.push(c).window_commands, ['one']);
});

test('Extended Isolation Forest uses oblique splits, is deterministic, and scores in (0, 1]', () => {
  const rng = createRng(3);
  const X = Array.from({ length: 400 }, () => Array.from({ length: 6 }, () => rng() + rng() + rng()));
  const first = fitForest('eif', X, { trees: 50, seed: 9 });
  assert.deepEqual(fitForest('eif', X, { trees: 50, seed: 9 }), first);
  assert.notDeepEqual(fitForest('eif', X, { trees: 50, seed: 10 }), first);
  assert.ok(first.kind === 'eif');
  assert.equal(first.extension_level, 5);
  const splits = first.trees.flatMap((t) => t.normal).filter((n) => n.length > 0);
  assert.ok(splits.length > 0);
  assert.ok(splits.every((n) => n.filter((w) => w !== 0).length > 1), 'every cut spans features');

  const score = compileForest(first);
  const inliers = X.map(score);
  assert.ok(inliers.every((s) => s > 0 && s <= 1));
  assert.ok(score(Array(6).fill(12)) > Math.max(...inliers), 'a distant point is most anomalous');
});

test('average path length matches the published formula', () => {
  assert.equal(averagePathLength(1), 0);
  assert.equal(averagePathLength(2), 1);
  assert.ok(Math.abs(averagePathLength(256) - 10.244) < 0.01);
});

test('an unseen shell escape scores above most ordinary commands', () => {
  const detector = smallDetector();
  const benign = toEvents(benignSpecs(120, 5)).map(detector.scorer());
  const [attack] = toEvents([AWK_ESCAPE]).map(detector.scorer());
  const above = (d: 'iforest' | 'eif') =>
    benign.filter((b) => attack.scores[d] > b.scores[d]).length / benign.length;
  // Isolation Forest only cuts inside the range it was trained on, so on a toy set it knows a point
  // is unusual but not how far out it lies. Extended IF does not have that limit.
  assert.ok(above('iforest') > 0.75, `iforest ${above('iforest')}`);
  assert.ok(above('eif') > 0.95, `eif ${above('eif')}`);
  assert.ok(attack.exec_cues.length > 0);
});
