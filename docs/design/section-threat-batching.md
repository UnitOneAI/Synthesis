# First-run section threat batching

## Product contract

A saved graph supplies small named sections. Synthesis inventories the selected primary operations, reviews every operation across all six STRIDE categories, then investigates the returned scenarios. Supporting repositories remain available for cited bindings and controls. Neither batching nor an external-actor display filter changes the primary review scope.

A section is a completion unit. A threat batch is an execution unit within that section. The planner defaults to three operations per section (maximum four), grouped by repository, component, source file, route family, read/write behavior and source scope. Those groups are not declarations of trust boundaries. There is no JCI repository name hardcoding.

## First-run sharing

An evidence budget chooses the number of related cases in each request (safety maximum four) when they share exact source records and their combined transmitted packet fits 160,000 bytes after lossless source-text packing. A larger or unrelated group is split, never silently dropped. Identical source and context are supplied once; each case retains its primary-operation anchors, missing evidence and deployment conditions. The batch explicitly makes the already hash-checked source from related cases available as supporting context; it never treats another operation as the current entry point. The existing lossless source-window transport additionally pools overlapping lines. Batch admission uses that transmitted size, so repeated source text does not force a needless split. When packing is disabled, the original byte limit applies unchanged.

The model analyzes a shared control once and returns a separate applicability decision for each case: enforces, ineffective, not applicable, or unresolved. Each enforcing or ineffective use must cite that case's entry and path binding, and the control must appear in its applicable-controls evidence. A control that is not applicable instead cites the case's registration or control evidence showing why the helper is excluded; it must not pretend that an unused helper is on the path. Entry and path obligations, plus the input trace, must retain a citation to that case's primary-operation window. Supporting source is retained in the evidence record and rechecked on resume. Every case still receives the original complete engineering assessment and validator. A common helper name does not establish enforcement.

All supported cases receive a separate challenge request. The challenge assesses source and applicability again; a shared initial conclusion is a hypothesis, not proof. A failed case cannot discard successful siblings. Follow-up retrieval targets only unresolved cases. Invalid batches shrink on bounded retries. Provider authorization or transport failures stop dispatch and preserve saved progress.

## Provider contract

Native schema compilation rejected a deeply nested array of complete assessment schemas during qualification. The batch envelope therefore uses a bounded `assessmentJson` string per case. This contains the complete original assessment object, with its schema supplied in the field description. Synthesis parses it and runs the same full local schema, enum, evidence, consistency and condition validation as the serial path. The outer native schema is small. Invalid JSON or a missing case becomes a visible failed case; it never counts as coverage. No schema checks are removed to accommodate provider limits.

This is a transport choice, not a fallback to unvalidated prose. The normal serial pathway remains available and unchanged. Automatic sections opt into batching; manual STRIDE and CWE behavior is unchanged.

## Completion and accounting

Six-category completion is still evaluated per operation. Every supported threat needs established entry, sensitive operation, path binding and applicable-control obligations, a consistent conditional conclusion and an independent challenge. Ruled-out cases need cited blocking evidence. Missing implementation stays incomplete; runtime exposure is never inferred from static code.

One provider dispatch is charged once even if it assesses four cases. Each case retains the shared attempt ID; per-case counts are not token charges. Cached replay records no provider attempt. All retries and errors remain metered, including unknown usage. Byte reductions are not advertised as token savings. Cold qualification disables the local cache in both paths.

## Reader contract

The default report shows the decision, impact, actor/access, decisive control, every required deployment condition, developer action, validation step and source citations. The full path, opposing evidence and review rationale follow in an appendix retained in HTML and PDF. All six category decisions stay in the matrix; their full supporting narratives remain in the appendix. No saved conclusion is rewritten by an extra model call, and no sentence or prerequisite is truncated for layout. The technical export retains detailed records.

## Visual

```mermaid
flowchart TD
    G[Saved graph across loaded repositories] --> I[Inventory selected primary operations]
    I --> S[Named section: related operations in a code area]
    S --> C[All six STRIDE categories for every operation]
    C --> P[Follow cited entry, sensitive operation and controls]
    P --> B[Batch related cases; supply common evidence once]
    B --> A[Shared control analysis with separate applicability for each case]
    A --> V[Validate primary anchors and explicitly supplied supporting source]
    V -->|Supported| X[Independent challenge of each positive]
    V -->|Exact code missing| P
    X --> D{Section evidence and category decisions settled?}
    D -->|Yes| R[Completed section report; continue next section]
    D -->|Unresolved| Q[Specific blocker; continue independent sections]
```

Local exact-request caching complements this first-run sharing. It does not make the gateway remember earlier prompts. A new route cannot inherit an assessment based on similarity alone.

## Competitive claim boundary

Microsoft documents MDASH source graphs, attack-surface/threat-model preparation, specialized auditor agents, independent debate, LSP-based validation and runtime context. Synthesis must not claim those capabilities are unique. The proposed JCI differentiation is an explicit system threat-model review package with section completion, all-six-category decisions, actor/boundary assumptions and deployment-specific actions. Accuracy, speed or cost superiority requires a same-scope benchmark; none against MDASH has been performed.

Sources checked 2026-11-28: [Microsoft overview](https://learn.microsoft.com/en-us/security-exposure-management/ai-code-security-overview), [Microsoft FAQ](https://learn.microsoft.com/en-us/security-exposure-management/codename-mdash-faq).

## Source ownership qualification

Live qualification exposed a distinction that a simple shared source pool missed: related cases can retrieve different windows of the same helper. Restricting all citations to the original per-case windows rejects legitimate supporting evidence; allowing any source to replace the entry lets cases bleed into one another. The final contract makes additional supporting windows explicit while mechanically requiring the case's own entry and path anchors. The original complete validator still checks each exact range and hash; independent challenge still checks semantic applicability. Missing-source gaps are not silently cleared by pooling.

## Cold engineering qualification

The matched open-autofix comparison refreshed the same four engineering assessments and positive challenges, with local cache disabled and zero provider-reported cache tokens. Serial used 9 requests, 255,276 tokens and 721.7 seconds. Three-case grouping used 6 requests, 219,540 tokens and 602.4 seconds: 14.0% fewer tokens and 16.5% less time. A separate four-case grouping used 7 requests, 258,857 tokens and 690.2 seconds: 1.4% more tokens and 4.4% less time. All attempts and validation follow-ups are included. These are single matched runs, not a universal speed guarantee. This earlier result motivated adaptive capacity planning; it does not establish a universally optimal case count.

Both batching runs settled all four cases with independent challenges and preserved the existing section's six-category decisions and other four assessments. They are engineering-stage refresh measurements, not a fresh whole-section discovery benchmark or a prediction for JCI's gateway. The graph was unchanged.

## Evidence-based admission (0.14.1)

There is no target of three cases. Assessment and independent challenge calibrate separately using real pending work. Without matching observations, reserve the existing 8,192-token single-case allowance, so the first request is an individual case. Successful reported responses provide per-case output-size estimates, allocated by returned JSON size. Forecast from the largest recent per-case response and tokens per explanation unit (four mandatory obligations, source records, entry points, gaps and conditions), with a 25% margin. Keep 20% of the 16,384-token response capacity as headroom. These are explicit conservative planning estimates, not billing figures or proof of sufficient context.

A candidate joins only with shared hash-checked source, positive transmitted-input savings, a combined packet at most 160,000 bytes and expected output within that headroom. Four is a safety ceiling, not the preferred size. No case is dropped when a limit is reached. Failed cases retry individually; successful siblings remain saved. Recent partially invalid batches also cap future groups to the number of valid cases observed (at least one); the window is the last 20 matching reported requests. This controls repeated failed batching across sections, not just retries of the same cases. Compatible calibration is keyed by provider, deployment/model, gateway base URL, API version, structured-output setting, prompt and stage. Failed or unknown-usage responses do not establish capacity. Cached original response sizes may inform sizing without adding any billed usage.

Each attempt records its evidence bytes, expected output, sample count, accepted cases and the next deferral reason. The UI exposes the latest decision. Existing category, source, control-applicability and challenge validators are unchanged. No runtime execution or graph rebuild is added.

The supplied validation command compares serial and adaptive engineering reviews of the same bounded scenario set in isolated copies, with local caching disabled and no prior sizing advantage. It locks but never saves the original workspace, opens its graph read-only, and verifies graph/snapshot integrity. It exports both human reports and paired conclusions, conditions, source citations, usage and timing. It withholds savings if cases, completed challenges, six-category coverage, outcome labels, usage or integrity do not match. Semantic disagreements still require review; equal counts are not equivalent detection.


## Control reference correction (0.14.2)

The 0.14.1 cold adaptive trial regressed: 338,900 reported tokens and 909.7 seconds for four fresh engineering assessments/challenges, versus the earlier serial baseline of 255,276 and 721.7. The model repeated control bindings in its engineering obligations and again in controlApplications. Three otherwise related cases failed on omitted route bindings, absent non-applicability registration references, or inconsistent control citation membership. Those are contract failures, not evidence that larger batches are inherently worse. Per-case validation failures now survive as diagnostic events.

The new wire contract replaces repeated bindingCitations with explicit bindingObligations references. Enforcing/ineffective applications reference entry, path-binding and applicable-controls. Not-applicable/unresolved applications reference applicable-controls. The application resolves references within that exact case, includes the explicitly referenced shared implementation in its control evidence, then applies the existing complete validator. It does not infer applicability, change statuses, clear missing-source gaps, invent lines, replace primary entry evidence or waive a challenge. Original registration evidence is required for non-applicability. An unresolved binding stays needs-context even if the shared implementation is known. Legacy explicit-citation responses retain their original validation behavior.

Source ownership, hash/range checks, four code obligations, condition consistency, per-operation six-category completion and independent positive challenges remain required. Reference expansion is transport normalization, not a new model judgment. Changed prompts/contracts start fresh calibration and cache keys; saved compatible completed sections and the graph remain intact. Performance must be measured with all retries included, not inferred from smaller payloads or passing tests.

The correction also retains deterministic source-window resolutions: if a cited record identifies the correct immutable repository/path/hash but another supplied window contains the exact cited lines, use that supplied window and record the original/resolved IDs. Unknown IDs, different hashes/files, unseen ranges, redacted lines and another operation's entry remain invalid. No new source text is generated.

An assessment that establishes all code obligations but leaves its disposition needs-context is handed to independent decision review instead of a formatting retry. It remains pending. If that review produces a new positive conclusion, a further independent positive challenge is required before completion. Genuine missing implementation and control bindings remain incomplete; no result is automatically upgraded to support.

Live qualification also exposed a reference-expansion defect: six original control citations plus shared references became nine entries, although two were entirely contained in already cited verified ranges. After validating every source reference, the resolver now retains the covering ranges and records the original list in `citationCompactions`. It never joins disjoint ranges, drops source lines or increases the eight-citation allowance. Oversized original provider lists are rejected before expansion; truly distinct excess ranges and unseen source remain invalid. Both positive challenges in that recorded response now validate without another model request. That replay is a correctness regression check, not a live speed measurement.
