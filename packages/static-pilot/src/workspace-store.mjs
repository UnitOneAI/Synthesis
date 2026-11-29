import fs from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { randomUUID } from "node:crypto";
import { sha, within } from "./sources.mjs";
import { captureCheckpoint, writeCheckpointRecords, atomicCheckpointFile, readWorkspaceSnapshot, pruneCheckpointRecords } from "./checkpoint-records.mjs";
const MAX = 180 * 1024 * 1024;
export async function workspaceStore(root, folder) {
  const dir = path.resolve(
    folder ||
      path.join(
        os.homedir(),
        ".synthesis",
        "workspaces",
        sha(root).slice(0, 20),
      ),
  );
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const real = await fs.realpath(dir);
  if (within(root, real))
    throw Error("Workspace must be outside the analyzed source root");
  const file = path.join(real, "snapshot.json"),
    lockFile = path.join(real, "writer.lock");
  let lock;
  try {
    lock = await fs.open(lockFile, "wx", 0o600);
    await lock.writeFile(String(process.pid));
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
    const pid = Number(await fs.readFile(lockFile, "utf8"));
    if (Number.isInteger(pid) && pid > 0) {
      try {
        process.kill(pid, 0);
        throw Error("Workspace is already open by another process");
      } catch (e) {
        if (e.code !== "ESRCH") throw e;
      }
    } else throw Error("Workspace lock is invalid; inspect it before removing");
    await fs.unlink(lockFile);
    lock = await fs.open(lockFile, "wx", 0o600);
    await lock.writeFile(String(process.pid));
  }
  let pending = Promise.resolve();
  const knownRecords = new Map();
  async function load() {
    const data = await readWorkspaceSnapshot(real, sha(root));
    if (!data) return null;
    const { model, manifest } = data;
    if (!manifest || !Array.isArray(manifest.repositories) || !model ||
        model.staticOnly !== true || !Array.isArray(model.interfaces) ||
        !Array.isArray(model.evidence) || !Array.isArray(model.sources))
      throw Error("Invalid workspace model");
    return data;
  }
  function save(data) {
    let captured;
    try { captured = captureCheckpoint(data, sha(root)); }
    catch (error) { return Promise.reject(error); }
    const write = async () => {
      await writeCheckpointRecords(real, captured.records, knownRecords);
      let prior;
      try { prior = await fs.readFile(file, 'utf8'); } catch (error) { if (error.code !== 'ENOENT') throw error; }
      if (prior && prior !== captured.json) await atomicCheckpointFile(path.join(real, 'snapshot.previous.json'), prior);
      // Publish only after every referenced record is durable. An interrupted
      // write leaves the old index and its immutable records usable.
      await atomicCheckpointFile(file, captured.json);
    };
    pending = pending.catch(() => {}).then(write);
    return pending;
  }
  async function archiveReview(model) {
    if (!model?.aiReview?.coverage?.completedBatches) return null;
    const data = {
      version: 1,
      interpretation:
        "Prior saved STRIDE response checkpoint; not current review coverage",
      sourceRevision: model.modelRevision,
      graphGeneration: model.sourceGraph?.generation,
      graphFingerprint: model.sourceGraph?.fingerprint,
      sources: model.sources.map(({ name, snapshot, revision }) => ({
        name,
        snapshot,
        revision,
      })),
      architecture: model.architecture,
      review: model.aiReview,
    };
    const json = JSON.stringify(data);
    if (Buffer.byteLength(json) > MAX)
      throw Error("Prior review exceeds archive size limit");
    const digest = sha(json),
      directory = path.join(real, "review-history");
    await fs.mkdir(directory, { recursive: true, mode: 0o700 });
    if (
      (await fs.lstat(directory)).isSymbolicLink() ||
      !within(real, await fs.realpath(directory))
    )
      throw Error("Review archive directory must remain inside the workspace");
    const target = path.join(directory, `stride-${digest}.json`);
    try {
      const stat = await fs.lstat(target);
      if (
        !stat.isFile() ||
        stat.isSymbolicLink() ||
        stat.size > MAX ||
        sha(await fs.readFile(target, "utf8")) !== digest
      )
        throw Error("Existing review archive failed integrity validation");
      return { file: path.basename(target), digest };
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    const temp = path.join(directory, randomUUID() + ".tmp");
    try {
      await fs.writeFile(temp, json, { flag: "wx", mode: 0o600 });
      await fs.rename(temp, target);
    } finally {
      await fs.rm(temp, { force: true });
    }
    return { file: path.basename(target), digest };
  }
  async function close() {
    await pending.catch(() => {});
    await pruneCheckpointRecords(real).catch(() => {});
    await lock.close();
    await fs.unlink(lockFile).catch(() => {});
  }
  return { dir: real, load, save, archiveReview, close };
}
