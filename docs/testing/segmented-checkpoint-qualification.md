# Large workspace checkpoint qualification — 0.14.3

Problem: a JCI automatic-section run stopped before its first provider request with `Workspace exceeds checkpoint limit`. The v1 workspace writer serialized the complete model, retained review scopes and section results into one JSON envelope capped at 180 MiB.

Change: snapshots larger than one record use a v2 index and content-addressed JSON records, each bounded to 1 MiB. Serialization captures state before asynchronous writes. Records are written and synced before the index is atomically replaced. Identical records are reused. The preceding index is retained. On graceful shutdown, records not referenced by either index are removed. Small snapshots retain the v1 format. The loader accepts both formats; offline diagnostic export uses that same loader. No prompt, graph extraction, STRIDE completion or CWE coverage policy changed.

## Reproduction and recovery checks

`test/checkpoint-records.test.mjs` runs on the standard Linux, macOS and Windows release matrix:

- A 1,461-section fixture contains 245,554,654 bytes of distinct serialized review payload, exceeding the old 180 MiB limit. It saves, closes, reopens and exactly restores every field. A later section/CWE update writes only changed record groups.
- Legacy migration retains source graph identity, all six category names, section completion, and CWE completed/pending progress.
- Failed index publication leaves the previous checkpoint readable. A retry succeeds. Concurrent queued saves capture the value at submission rather than a later mutation.
- Missing records, changed content and invalid references fail closed. Unicode, undefined/array-null semantics, literal prototype-like property names and dates round-trip as JSON. Circular data leaves the previous checkpoint intact.
- Automatic-section integration restores a segmented snapshot, skips compatible completed work with zero provider calls, and exports the completed report. A failed first checkpoint makes zero provider calls.
- Small error exports distinguish checkpoint size, integrity, disk-full and access failures without leaking filesystem paths.

Local oversized-fixture measurement (not a JCI throughput promise): approximately 234 MiB payload; 26 KiB index; 247 records; about 2.4 seconds initial save and 0.45 seconds restore in an isolated run. A subsequent section update added two records. Full-suite concurrent disk activity changes timing.

## Existing open-autofix graph

A copy of the existing completed section workspace was migrated and reopened using the existing disk graph. All saved model fields compared equal after migration. The authenticated section-report endpoint returned a complete report for the same three operations; all six categories and the existing completion verdict were retained. Source graph tables and original input files were unchanged. Offline CLI diagnostic ZIP export succeeded from the v2 snapshot. No provider calls were made, and this was not a new threat-analysis benchmark.

Local evidence: `validation-system-workspace/checkpoint-storage-2026-11-28/results.json`, `preserved-open-autofix-section.html` and `diagnostics.zip` outside the repository.

## Operational limits

This removes the single-JSON checkpoint cap, not the application's in-memory review model. Memory and available disk still constrain very large runs. New/changed records accumulate during an active run; graceful shutdown removes unreferenced versions while preserving the current and preceding index. Backups must include the whole workspace, especially `checkpoint-records/`. To use an older application release, restore the complete pre-migration backup. Deployment conclusions and gateway access still require validation in the JCI environment.
