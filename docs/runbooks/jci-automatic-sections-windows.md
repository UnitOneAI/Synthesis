# JCI automatic section threat modeling — 0.14.4

This runs on the existing graph. It automatically chooses small sections and finishes their code investigations before advancing. There is no operation-selection confirmation. Reports are available as sections finish. A real missing implementation can block a section; it is never exported as complete. Other independent sections continue. Gateway access failures stop the run and preserve saved progress.

Use the existing Git and Node.js installation (Node 22.16+ or 24; both release lines are tested). Synthesis runs natively in PowerShell, reads the local graph and clones, sends bounded redacted evidence to the configured JCI gateway, and saves checkpoints locally. Set the gateway key before starting the server; restart the server after changing the key.

## 1. Update Synthesis

If a review is currently running, let it finish or use **Stop review** and wait for saved progress before updating. Then stop the server with **Ctrl+C**. Paste into PowerShell:

```powershell
$ErrorActionPreference = 'Stop'
$workspace = 'C:/SynthesisState/JCI-Metasys'
if (-not (Test-Path "$workspace/snapshot.json")) { throw 'Saved snapshot missing.' }
if (-not (Test-Path "$workspace/graph.sqlite")) { throw 'Saved graph missing.' }
$backup = 'C:/SynthesisState/Backups/JCI-Metasys-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Force $backup | Out-Null
Copy-Item -LiteralPath $workspace -Destination "$backup/Workspace" -Recurse
Set-Location 'C:/Tools/Synthesis'
if (git status --porcelain) { throw 'Preserve local tool changes before updating.' }
git fetch origin main
if ($LASTEXITCODE -ne 0) { throw 'GitHub fetch failed. Resolve GitHub access before continuing.' }
git switch main
if ($LASTEXITCODE -ne 0) { throw 'Could not switch to main.' }
git merge --ff-only origin/main
if ($LASTEXITCODE -ne 0) { throw 'Update failed. Keep the checkout and resolve its branch difference.' }
Set-Location 'C:/Tools/Synthesis/packages/static-pilot'
npm ci --ignore-scripts
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed.' }
npm run check
if ($LASTEXITCODE -ne 0) { throw 'Application checks failed.' }
node -p "require('./package.json').version"
```

Expect **0.14.4 or later**. Keep the JCI clones unchanged.

## 2. Start with the gateway

Use the approved JCI gateway key. No Azure login or Docker is needed for Synthesis.

```powershell
$ErrorActionPreference = 'Stop'
Set-Location 'C:/Tools/Synthesis/packages/static-pilot'
New-Item -ItemType Directory -Force 'C:/SynthesisState/Exports/Traces' | Out-Null
$gatewaySecret = Read-Host 'JCI gateway subscription key' -AsSecureString
$env:CLAUDE_API_KEY = [System.Net.NetworkCredential]::new('', $gatewaySecret).Password
Remove-Variable gatewaySecret
if ([string]::IsNullOrWhiteSpace($env:CLAUDE_API_KEY)) { throw 'Gateway key is empty.' }
$env:SYNTHESIS_STRUCTURED_OUTPUTS = '1'
$env:SYNTHESIS_REQUEST_TIMEOUT_MS = '300000'
node src/cli.mjs serve --source-root 'C:/builds/git/jci-products' --workspace 'C:/SynthesisState/JCI-Metasys' --graph-storage sqlite --trace-dir 'C:/SynthesisState/Exports/Traces' --provider anthropic-gateway --base-url 'https://apim-apimhub-devqa-eastus2-ndmz.azure-api.net/anthropic' --model 'claude-opus-4-6-1' --api-version '2023-06-01'
```

These are the previously supplied gateway settings. Native structured output must be supported by the approved deployment. A 403 requires fixing gateway authorization; repeatedly resuming will not repair the key.

## 3. Run automatically

1. Open the server's local access link, then **Sources → Open saved graph**. Enable redacted source sharing with the configured gateway. Do not rebuild unchanged clones.
2. Open **4 · STRIDE matrix**. The **Automatic section threat modeling** panel states which saved primary repositories will be used. With no repository scope saved, it uses all loaded repositories. If API Gateway and MUI are already saved, that selection is retained; other repos remain supporting evidence.
3. Set parallel review workers to **4** if allowed by the gateway.
4. Click **Plan and run sections automatically**. No JSON, scope preview or operation confirmation is required. This mode continues across sections; the legacy request-budget box does not stop it after 12 calls.
5. Leave the Synthesis server running and prevent the Windows machine from sleeping. Each completed section gets its own **Export section · PDF** button. Save under `C:/SynthesisState/Exports` and disable browser print headers/footers.

The **complete** state requires every named operation to have a cited decision in all six categories, with all returned scenarios assessed. Supported conditional threats may still have deployment questions: these concern applicability, not missing code. A section can contain no identified threats, but must still show six evidence-backed category conclusions.

**Stop review** preserves checkpoints. After restart, click the same automatic-run button: compatible completed sections are skipped, interrupted work resumes, and remaining sections continue. Unchanged blocked investigations are not repeatedly billed. Inspect **Why not complete** for the exact missing code or binding. Provider failures stop globally; correct gateway access and resume. Partial diagnostic exports remain available but cannot carry a complete-section label.

The 0.14.2 review-policy update reopens eligible exhausted evidence-validation failures once so the corrected control contract can run. It keeps previous attempts and costs, skips compatible completed sections, and does not repeatedly reopen unchanged blockers.

Browser PDF downloads are not automatically placed in the trace directory. Traces are written automatically to `C:/SynthesisState/Exports/Traces`. Existing CWE scanning and manual STRIDE modes remain available.

## Local caching — no gateway change

Automatic sections now create `C:/SynthesisState/JCI-Metasys/review-cache.sqlite` automatically. The gateway settings above stay the same. No provider prompt caching is requested.

The section panel separates **provider requests**, **reported tokens**, **local assessments reused**, and **duplicate input avoided**. Reused assessments make no model call. New assessments receive compact source evidence with the same lines and citations. Byte savings are not a token estimate.

Keep the workspace when updating or restarting. Compatible completed sections already skip work; this cache additionally recovers exact validated responses when a review projection must be replayed. New code, assumptions, prompts or model settings require compatible fresh review. It does not reuse a conclusion for a different route simply because a helper matches. Existing 0.13.0 completed sections remain saved; the new cache starts empty and fills as new eligible requests finish.

If the cache is unavailable, the UI reports that review is proceeding without it. Do not delete `snapshot.json` or `graph.sqlite` to clear a cache. If troubleshooting requires clearing only the cache, stop Synthesis first and remove only `review-cache.sqlite`. Cached response prose is confidential workspace data, and is excluded from diagnostic/graph exports.

## Shared evidence and readable reports

The same **Plan and run sections automatically** button now sizes each request from shared evidence, source size and measured response capacity. Common source and control analysis are shared, but each threat retains its own cited path, conditions and independent challenge. Control applications now reference each case's existing engineering evidence instead of repeating citation lists. Synthesis resolves these references and applies the same source, ownership, binding and completeness checks. Nothing additional needs enabling. The first assessment and challenge may run individually to learn response size; subsequent requests adapt. Expand **Why this request has … cases** to see the reason. Keep using the existing graph; completed compatible sections stay saved.

The section panel shows provider requests, case assessments/challenges and the requests that batched related threats. These are different counts: a shared request is billed once. All six categories still apply to every operation. A batch or section with missing evidence cannot claim completion.

Reports place the decision, impact, conditions and developer action first. The full supporting argument and category evidence follow in an appendix, including in PDF. Save the complete report; no need to expand hidden evidence before printing. This is static analysis of source and collected configuration, not a live reachability test.

## Validate on JCI without changing the saved review

1. Update and run as above. Keep the desired primary repositories selected (for example API Gateway and MUI); all other loaded repos remain supporting evidence. Run automatic sections. Once one section is **complete**, stop review, then stop the server with Ctrl+C. Keep the same PowerShell window so its gateway key remains available.
2. List eligible completed sections (no model calls):

```powershell
Set-Location 'C:/Tools/Synthesis/packages/static-pilot'
node scripts/validate-section-batching.mjs --workspace 'C:/SynthesisState/JCI-Metasys' --source-root 'C:/builds/git/jci-products'
```

3. Run one bounded comparison, using the first completed section automatically:

```powershell
node scripts/validate-section-batching.mjs --workspace 'C:/SynthesisState/JCI-Metasys' --source-root 'C:/builds/git/jci-products' --output 'C:/SynthesisState/Exports' --run --cases 4 --max-requests 12 --provider anthropic-gateway --base-url 'https://apim-apimhub-devqa-eastus2-ndmz.azure-api.net/anthropic' --model 'claude-opus-4-6-1' --api-version '2023-06-01'
if ($LASTEXITCODE -ne 0) { throw 'Validation did not finish. Inspect the message and saved checkpoint before retrying.' }
```

This makes **at most 24 provider requests total**, including retries, reviewing at most four scenarios twice. It is a paid validation sample, not another 4,000-packet run. Neither run uses the local response cache. The original workspace and graph remain unchanged. No deployment or target code is executed. To select another completed section, append `--section-id` followed by an ID from step 2. Prefer a section with at least two scenarios; a single scenario cannot demonstrate batching savings.

4. Open the new `batch-validation-...` folder under Exports. `READ-ME.md` summarizes counts, time and tokens. `serial-report.html` and `adaptive-report.html` can be printed to PDF. `comparison.json` pairs every selected conclusion, deployment condition and citation, and records each sizing decision.
5. Accept the sample only when both modes settle every selected case, all six category decisions remain present, both file-integrity checks pass, and there are no unknown usage requests or unexplained outcome differences. Compare the cited path, controls and conditions; matching counts alone are insufficient. A negative savings value means adaptive batching was more expensive or slower for this sample. A partial or failed sample cannot claim success.
6. Restart Synthesis using step 2 above. The original completed section and other progress are retained. Repeat qualification on a different representative section when useful, such as MUI input handling versus gateway routing; do not infer whole-JCI savings from one sample.


## Large workspace checkpoint fix — 0.14.4

If the previous run stopped with **Workspace exceeds checkpoint limit**, update using steps 1–2 above. Open the saved graph and click **Plan and run sections automatically** again. Do not rebuild the graph. The failed first section is retried; compatible completed reviews remain saved. This update changes storage, not STRIDE/CWE prompts, evidence requirements, or the selected scope.

Large workspaces now use a small `snapshot.json` index and integrity-checked files in `checkpoint-records/`. The first successful save migrates the existing workspace automatically. Unchanged records are reused. Missing or changed records stop restoration with a clear error, rather than silently discarding progress. A failed save stops review before further work proceeds. `snapshot.previous.json` retains the preceding saved index; it is not an independent backup without its records.

Back up the **entire workspace** after stopping Synthesis, including `checkpoint-records`, all SQLite databases, and the snapshot files. Do not copy only `snapshot.json`, delete record files, or open a migrated workspace with an older release. To roll back the application, restore the complete pre-update backup. Unreferenced records are cleaned up on graceful shutdown; keep disk space available during long runs. Temporary stop/resume does not spend tokens again on compatible completed reviews.

The small **Export errors** download now distinguishes a checkpoint size limit, an integrity failure, a full disk, and file-access errors. It does not expose source text or credentials. No browser developer tools are needed to identify these storage failures.

## Read live section progress

The progress card is inside **Automatic section threat modeling**, next to its run and stop controls.

- **Current section and stage:** planning, reviewing all six categories, following controls, assessing candidates, challenging conclusions, or saving. Stages can repeat when new evidence is found.
- **Completed / total sections:** only completed static reviews count. Active, pending, blocked and failed sections are separate. Model request counts are not a completion percentage.
- **Requests, reported tokens and active requests:** these describe this run. Unknown usage stays explicit. Four configured workers is a ceiling; a dependent challenge can use just one.
- **Last review activity and last saved checkpoint:** distinguish review work from a responding server. A slow request is not labeled failed.
- **Completed reports available now:** export a finished section while other sections continue. The detailed table below is a saved snapshot; **Refresh saved section details** refreshes it without restarting analysis.
- **Status unavailable:** the browser cannot confirm the job's state. It continues trying to reconnect; a stalled status request times out without stopping the server review. Keep the server running and check status before starting another review.

This update adds no model requests, changes no STRIDE categories, and does not rebuild the saved graph. Existing checkpoints remain compatible.
