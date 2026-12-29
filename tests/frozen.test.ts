import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { FrozenDetector, saveBundle, splitBenign, trainBundle } from '../src/core/bundle';
import { benignSpecs, toEvents, trainSmall } from './helpers';

const fresh = toEvents(benignSpecs(80, 99));

test('a bundle saved and loaded gives identical scores, with no refit', () => {
  const bundle = trainSmall();
  const direct = new FrozenDetector(structuredClone(bundle), 'direct');
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'bundle-')), 'b.json');
  saveBundle(bundle, file);
  const before = fs.readFileSync(file);
  const loaded = FrozenDetector.load(file);
  for (const variant of Object.keys(bundle.models)) {
    assert.deepEqual(fresh.map(loaded.scorer(variant)), fresh.map(direct.scorer(variant)), variant);
  }
  loaded.verifyIntegrity();
  assert.deepEqual(fs.readFileSync(file), before);
});

test('fit() on a frozen detector throws, and its state cannot be changed', () => {
  const detector = new FrozenDetector(trainSmall(), 'b');
  assert.throws(() => detector.fit(), /Zero-refit violation/);
  assert.throws(() => {
    detector.model().thresholds.iforest.fpr_1pct.threshold = 0;
  }, TypeError);
  assert.throws(() => detector.model().scaler.mean.push(1), TypeError);
});

test('a tampered bundle is refused', () => {
  const bundle = structuredClone(trainSmall());
  bundle.models.session_n3.thresholds.iforest.fpr_1pct.threshold += 0.01;
  assert.throws(() => new FrozenDetector(bundle, 'b'), /integrity/);
});

test('training is reproducible and never reads the final 30%', () => {
  const events = toEvents(benignSpecs(600));
  const { holdout } = splitBenign(events);
  const options = { sourceFile: 't', sourceSha256: 't', forest: { trees: 20 } } as const;
  const first = trainBundle({ events, ...options });
  assert.equal(trainBundle({ events, ...options }).sha256, first.sha256);

  const poisoned = holdout.map((e) => ({ ...e, command_line: 'rm -rf /', argv: ['rm', '-rf', '/'], euid: 0 }));
  const altered = trainBundle({ events: [...events.slice(0, -holdout.length), ...poisoned], ...options });
  assert.equal(altered.sha256, first.sha256);
});

/** Follows relative imports from a file and returns every source file it can reach. */
function reachable(entry: string, seen = new Set<string>()): Set<string> {
  if (seen.has(entry)) return seen;
  seen.add(entry);
  for (const [, spec] of fs.readFileSync(entry, 'utf8').matchAll(/from '(\.[^']+)'/g)) {
    const base = path.join(path.dirname(entry), spec);
    const file = [`${base}.ts`, path.join(base, 'index.ts')].find((f) => fs.existsSync(f));
    if (file) reachable(file, seen);
  }
  return seen;
}

test('no inference path contains a call that fits the novelty model', () => {
  for (const entry of ['server/index.ts', 'cli/predict.ts', 'cli/replay.ts', 'cli/evaluate.ts']) {
    for (const file of reachable(entry)) {
      const normal = file.replaceAll('\\', '/');
      // These two define the fitting functions. cli/train.ts is the only caller.
      if (normal === 'src/core/bundle.ts' || normal === 'src/core/forest.ts') continue;
      const source = fs.readFileSync(file, 'utf8');
      assert.doesNotMatch(source, /\b(?:trainBundle|fitForest|CommandBaseline\.fit)\(|\.fit\(/, `${entry} -> ${normal}`);
    }
  }
});
