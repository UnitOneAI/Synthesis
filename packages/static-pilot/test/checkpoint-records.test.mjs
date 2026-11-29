import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { workspaceStore } from '../src/workspace-store.mjs';
import { readWorkspaceSnapshot } from '../src/checkpoint-records.mjs';
import { sha } from '../src/sources.mjs';

async function fixture(t) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'synthesis-checkpoint-'));
  const root = path.join(dir, 'source'), workspace = path.join(dir, 'workspace');
  await fs.mkdir(root);
  let store = await workspaceStore(root, workspace);
  t.after(async () => { await store.close(); await fs.rm(dir, { recursive: true, force: true }); });
  return { root, workspace, get store() { return store; }, async restart() { await store.close(); store = await workspaceStore(root, workspace); } };
}
const model = () => ({ staticOnly: true, interfaces: [], evidence: [], sources: [], modelRevision: 'unchanged',
  sourceGraph: { storage: 'sqlite', fingerprint: 'same-graph', generation: 7 },
  cweModelReview: { status: 'partial', completed: ['cwe-one'], pending: ['cwe-two'] },
  automaticSections: { plan: { id: 'same-plan' }, results: {} } });
const state = () => ({ manifest: { repositories: [] }, model: model() });
const largeValue = () => Array.from({ length: 64 }, (_, i) => ({ id: i, text: `${i}:evidence`.repeat(4096) }));

test('legacy workspace migrates without changing graph, CWE progress or completed section evidence', async t => {
  const f = await fixture(t), data = state();
  data.model.automaticSections.results.done = { status: 'complete', categories: ['S', 'T', 'R', 'I', 'D', 'E'], evidence: largeValue() };
  await fs.writeFile(path.join(f.workspace, 'snapshot.json'), JSON.stringify({ version: 1, rootHash: sha(f.root), digest: sha(JSON.stringify(data)), data }));
  assert.deepEqual(await f.store.load(), data);
  await f.store.save(data);
  assert.equal(JSON.parse(await fs.readFile(path.join(f.workspace, 'snapshot.json'))).version, 2);
  await f.restart();
  assert.deepEqual(await f.store.load(), data);
  assert.deepEqual(await readWorkspaceSnapshot(f.workspace), data);
  const records = path.join(f.workspace, 'checkpoint-records');
  const before = await Promise.all((await fs.readdir(records)).map(async name => [name, (await fs.stat(path.join(records, name))).mtimeMs]));
  await f.store.save(data);
  assert.deepEqual(await Promise.all((await fs.readdir(records)).map(async name => [name, (await fs.stat(path.join(records, name))).mtimeMs])), before);
});

test('oversized portfolio checkpoints round-trip more than 180 MiB and reuse records on continuation', async t => {
  const f = await fixture(t), data = state();
  const count = 1461;
  // Distinct evidence, rather than one repeated reference or a compressed string.
  data.model.automaticSections.plan.sections = Array.from({ length: count }, (_, i) => ({ id: `section-${i}`, operationIds: [`op-${i}`] }));
  for (let i = 0; i < count; i++) data.model.automaticSections.results[`section-${i}`] = {
    status: i ? 'pending' : 'complete', evidence: (`section-${String(i).padStart(4, '0')} verified code\n`).repeat(6000),
    categories: ['S', 'T', 'R', 'I', 'D', 'E'],
  };
  const payloadBytes = Object.values(data.model.automaticSections.results).reduce((n, r) => n + Buffer.byteLength(JSON.stringify(r)), 0);
  assert.ok(payloadBytes > 180 * 1024 * 1024);
  const started = performance.now(); await f.store.save(data); const saved = performance.now();
  const indexBytes = (await fs.stat(path.join(f.workspace, 'snapshot.json'))).size;
  assert.ok(indexBytes < 1024 * 1024);
  const names = await fs.readdir(path.join(f.workspace, 'checkpoint-records'));
  await f.restart();
  const restored = await f.store.load(); const loaded = performance.now();
  assert.deepEqual(restored, data);
  restored.model.automaticSections.results['section-1'].status = 'complete';
  restored.model.cweModelReview.completed.push('cwe-two');
  await f.store.save(restored);
  const added = (await fs.readdir(path.join(f.workspace, 'checkpoint-records'))).filter(n => !names.includes(n));
  assert.ok(added.length <= 3, `Only changed record groups should be written, added ${added.length}`);
  assert.deepEqual(await f.store.load(), restored);
  t.diagnostic(JSON.stringify({ sections: count, payloadBytes, indexBytes, records: names.length, changedRecords: added.length, saveMs: Math.round(saved - started), restoreMs: Math.round(loaded - saved) }));
});

test('failed publish preserves prior checkpoint; retry and concurrent captures retain exact state', async t => {
  const f = await fixture(t), data = state(); data.model.evidence = largeValue();
  await f.store.save(data);
  const prior = await fs.readFile(path.join(f.workspace, 'snapshot.json'), 'utf8');
  const rename = fs.rename;
  fs.rename = async (from, to) => {
    if (path.basename(to) === 'snapshot.json') throw Object.assign(Error('Simulated disk full'), { code: 'ENOSPC' });
    return rename(from, to);
  };
  try {
    data.model.cweModelReview.status = 'complete';
    await assert.rejects(f.store.save(data), /disk full/);
  } finally { fs.rename = rename; }
  assert.equal(await fs.readFile(path.join(f.workspace, 'snapshot.json'), 'utf8'), prior);
  assert.equal((await f.store.load()).model.cweModelReview.status, 'partial');
  const first = f.store.save(data);
  data.model.modelRevision = 'next';
  const second = f.store.save(data);
  data.model.modelRevision = 'not saved';
  await Promise.all([first, second]);
  assert.equal((await f.store.load()).model.modelRevision, 'next');
});

test('missing, altered or redirected records fail closed instead of opening an empty workspace', async t => {
  const f = await fixture(t), data = state(); data.model.evidence = largeValue();
  await f.store.save(data);
  const directory = path.join(f.workspace, 'checkpoint-records'), name = (await fs.readdir(directory))[0], file = path.join(directory, name);
  const original = await fs.readFile(file);
  await fs.unlink(file);
  await assert.rejects(f.store.load(), /validation/);
  await fs.writeFile(file, Buffer.alloc(original.length, ' '));
  await assert.rejects(f.store.load(), /validation/);
  await assert.rejects(f.store.save(data), /validation/);
  await fs.writeFile(file, original);
  assert.deepEqual(await f.store.load(), data);
  const index = JSON.parse(await fs.readFile(path.join(f.workspace, 'snapshot.json'), 'utf8'));
  const find = node => node.kind === 'value' ? node : node.value ? find(node.value) : node.parts?.map(find).find(Boolean);
  find(index.data).hash = '../outside'; index.digest = sha(JSON.stringify(index.data));
  await fs.writeFile(path.join(f.workspace, 'snapshot.json'), JSON.stringify(index));
  await assert.rejects(f.store.load(), /validation/);
});

test('chunking preserves unicode, JSON semantics and literal keys without prototype mutation', async t => {
  const f = await fixture(t), data = state();
  data.model.extra = JSON.parse('{"__proto__":{"flag":"literal"},"constructor":"literal"}');
  data.model.extra.text = '😀\n"\\'.repeat(300000);
  data.model.extra.array = [undefined, NaN, null, { omitted: undefined }];
  data.model.extra.date = new Date('2026-01-01T00:00:00Z');
  const expected = JSON.parse(JSON.stringify(data));
  await f.store.save(data);
  assert.deepEqual(await f.store.load(), expected);
  assert.equal({}.flag, undefined);
  data.model.circular = data;
  await assert.rejects(f.store.save(data), /circular/);
  assert.deepEqual(await f.store.load(), expected);
});
