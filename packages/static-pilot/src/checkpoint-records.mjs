import fs from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { sha } from './sources.mjs';

const RECORD_BYTES = 1024 * 1024;
const INDEX_BYTES = 180 * 1024 * 1024; // Legacy snapshots retain their original read limit.
const DIRECTORY = 'checkpoint-records';
const invalid = () => Error('Workspace checkpoint validation failed; restore the whole workspace backup');

// Capture synchronously, before another review can mutate the model. Never form
// one unbounded JSON string. Containers larger than a record become ordered
// concatenations of independently hashed JSON records. Tags live outside user data.
export function captureCheckpoint(data, rootHash) {
  const records = new Map(), ancestors = new Set();
  const reference = (part) => {
    if (!part.json) return part;
    const hash = sha(part.json);
    records.set(hash, part.json);
    return { kind: 'value', hash, bytes: part.bytes };
  };
  const inline = (json) => ({ json, bytes: Buffer.byteLength(json) });
  function capture(value, key = '', depth = 0) {
    if (depth > 128) throw Error('Workspace checkpoint nesting exceeds supported depth');
    if (value && typeof value.toJSON === 'function') value = value.toJSON(key);
    if (!value || typeof value !== 'object') {
      // Only split strings that actually exceed a record, not ordinary code
      // windows. This lets adjacent small records share one disk write.
      const json = JSON.stringify(value);
      if (typeof value === 'string' && Buffer.byteLength(json) > RECORD_BYTES) {
        const parts = [];
        // UTF-16 slices are independently JSON escaped, so surrogate pairs also round-trip.
        for (let i = 0; i < value.length; i += RECORD_BYTES / 8)
          parts.push(reference(inline(JSON.stringify(value.slice(i, i + RECORD_BYTES / 8)))));
        return { kind: 'string', parts };
      }
      return json === undefined ? undefined : inline(json);
    }
    if (ancestors.has(value)) throw Error('Workspace checkpoint contains circular data');
    ancestors.add(value);
    const array = Array.isArray(value), parts = [];
    let entries = [], bytes = 2;
    const flush = () => {
      if (!entries.length) return;
      parts.push(reference(inline((array ? '[' : '{') + entries.join(',') + (array ? ']' : '}'))));
      entries = []; bytes = 2;
    };
    const keys = array ? value.keys() : Object.keys(value);
    for (const k of keys) {
      const child = capture(value[k], String(k), depth + 1) ?? (array ? inline('null') : undefined);
      if (!child) continue;
      if (!child.json) {
        flush();
        parts.push(array ? { kind: 'item', value: child } : { kind: 'property', key: k, value: child });
        continue;
      }
      const entry = (array ? '' : JSON.stringify(k) + ':') + child.json;
      const size = Buffer.byteLength(entry) + 1;
      if (bytes + size > RECORD_BYTES) flush();
      if (size > RECORD_BYTES) throw Error('Workspace checkpoint property name exceeds record limit');
      entries.push(entry); bytes += size;
    }
    ancestors.delete(value);
    if (!parts.length) return inline((array ? '[' : '{') + entries.join(',') + (array ? ']' : '}'));
    flush();
    return { kind: array ? 'array' : 'object', parts };
  }
  const captured = capture(data);
  if (captured.json) {
    // Small workspaces stay readable by existing tooling. Large workspaces migrate
    // only after all records are durable and the index is atomically replaced.
    return { json: `{"version":1,"rootHash":${JSON.stringify(rootHash)},"digest":${JSON.stringify(sha(captured.json))},"data":${captured.json}}`, records };
  }
  const digest = sha(JSON.stringify(captured));
  const json = JSON.stringify({ version: 2, rootHash, digest, data: captured });
  if (Buffer.byteLength(json) > INDEX_BYTES) throw Error('Workspace checkpoint index exceeds size limit');
  return { json, records };
}

async function recordDirectory(dir, create = false) {
  const target = path.join(dir, DIRECTORY);
  if (create) await fs.mkdir(target, { recursive: true, mode: 0o700 });
  const stat = await fs.lstat(target);
  if (!stat.isDirectory() || stat.isSymbolicLink() || await fs.realpath(target) !== target) throw invalid();
  return target;
}

export async function atomicCheckpointFile(file, text) {
  const temporary = path.join(path.dirname(file), randomUUID() + '.tmp');
  let handle;
  try {
    handle = await fs.open(temporary, 'wx', 0o600);
    await handle.writeFile(text);
    await handle.sync();
    await handle.close(); handle = null;
    await fs.rename(temporary, file);
  } finally {
    await handle?.close();
    await fs.rm(temporary, { force: true });
  }
}

export async function writeCheckpointRecords(dir, records, known = new Map()) {
  if (!records.size) return;
  const directory = await recordDirectory(dir, true);
  for (const [hash, json] of records) {
    const file = path.join(directory, hash + '.json');
    let stat;
    try { stat = await fs.lstat(file); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (stat) {
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > RECORD_BYTES) throw invalid();
      const signature = `${stat.ino}:${stat.size}:${stat.mtimeMs}:${stat.ctimeMs}`;
      if (known.get(hash) !== signature && sha(await fs.readFile(file, 'utf8')) !== hash) throw invalid();
      known.set(hash, signature);
    } else {
      await atomicCheckpointFile(file, json);
      stat = await fs.stat(file);
      known.set(hash, `${stat.ino}:${stat.size}:${stat.mtimeMs}:${stat.ctimeMs}`);
    }
  }
}

// Run only after the writer has stopped. Retain the current and preceding index;
// never remove records during a review or while a new checkpoint is publishing.
export async function pruneCheckpointRecords(dir) {
  const keep = new Set();
  const collect = node => {
    if (node?.kind === 'value' && /^[a-f0-9]{64}$/.test(node.hash)) keep.add(node.hash + '.json');
    if (node?.value) collect(node.value);
    for (const part of node?.parts || []) collect(part);
  };
  for (const name of ['snapshot.json', 'snapshot.previous.json']) {
    let index;
    try { index = JSON.parse(await fs.readFile(path.join(dir, name), 'utf8')); }
    catch (error) { if (error.code === 'ENOENT' && name !== 'snapshot.json') continue; return; }
    if (![1, 2].includes(index.version) || index.digest !== sha(JSON.stringify(index.data))) return;
    if (index.version === 2) collect(index.data);
  }
  let directory;
  try { directory = await recordDirectory(dir); } catch { return; }
  for (const name of await fs.readdir(directory))
    if (/^[a-f0-9]{64}\.json$/.test(name) && !keep.has(name)) await fs.unlink(path.join(directory, name));
}

// Read-only entry point shared by server restore and offline diagnostic export.
// ENOENT is tolerated only for the index: a missing referenced record is corruption.
export async function readWorkspaceSnapshot(dir, expectedRootHash) {
  dir = await fs.realpath(dir);
  const file = path.join(dir, 'snapshot.json');
  let envelope;
  try {
    const stat = await fs.lstat(file);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > INDEX_BYTES) throw invalid();
    envelope = JSON.parse(await fs.readFile(file, 'utf8'));
  } catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  if (![1, 2].includes(envelope.version) || (expectedRootHash !== undefined && envelope.rootHash !== expectedRootHash) ||
      envelope.digest !== sha(JSON.stringify(envelope.data))) throw invalid();
  if (envelope.version === 1) return envelope.data;
  let directory;
  try { directory = await recordDirectory(dir); } catch { throw invalid(); }
  async function restore(node, depth = 0) {
    if (!node || depth > 256) throw invalid();
    if (node.kind === 'value') {
      if (!/^[a-f0-9]{64}$/.test(node.hash) || !Number.isSafeInteger(node.bytes) || node.bytes < 1 || node.bytes > RECORD_BYTES) throw invalid();
      try {
        const record = path.join(directory, node.hash + '.json'), stat = await fs.lstat(record);
        if (!stat.isFile() || stat.isSymbolicLink() || stat.size !== node.bytes) throw invalid();
        const json = await fs.readFile(record, 'utf8');
        if (sha(json) !== node.hash) throw invalid();
        return JSON.parse(json);
      } catch { throw invalid(); }
    }
    if (node.kind === 'item') return [await restore(node.value, depth + 1)];
    if (node.kind === 'property') {
      if (typeof node.key !== 'string') throw invalid();
      return Object.fromEntries([[node.key, await restore(node.value, depth + 1)]]);
    }
    if (!Array.isArray(node.parts) || !['array', 'object', 'string'].includes(node.kind)) throw invalid();
    let result = node.kind === 'array' ? [] : node.kind === 'object' ? {} : '';
    for (const part of node.parts) {
      const value = await restore(part, depth + 1);
      if (node.kind === 'array') {
        if (!Array.isArray(value)) throw invalid();
        for (const item of value) result.push(item);
      } else if (node.kind === 'string') {
        if (typeof value !== 'string') throw invalid();
        result += value;
      } else {
        if (!value || typeof value !== 'object' || Array.isArray(value)) throw invalid();
        for (const [key, item] of Object.entries(value)) {
          if (Object.hasOwn(result, key)) throw invalid();
          Object.defineProperty(result, key, { value: item, writable: true, configurable: true, enumerable: true });
        }
      }
    }
    return result;
  }
  return restore(envelope.data);
}
