# How UnitOne threat modeling and CWE analysis work

**Use the code graph to investigate, test each conclusion against evidence, and finish small sections of the system.**

Synthesis reads source code and configuration. It does not execute application code, probe live endpoints, or run attacks. Threat modeling and CWE review share the saved graph, but are separate workflows in the current product.

## Tools, review roles and the feedback loop

![Tools and iteration](unitone-tools-and-iteration.svg)

The diagram shows logical review roles and the tools they use. It does not imply that every role is an independently deployed agent or that STRIDE and CWE run as one combined action. Both workflows reuse graph and evidence infrastructure; automatic section completion and separate challenges apply to threat modeling.

For example: a candidate mentions a missing authorization control → indexed search locates the attribute, global filters and middleware → graph traversal follows the relevant registration and handler → verified code windows show whether the control applies → assessment tests the proposed attack against that evidence → a separate challenge checks a supported threat → the reporter publishes the conclusion, source references and developer action. If an exact binding remains unavailable, the result records that question instead of claiming success. New evidence feeds the next investigation step.

Tree-sitter and configuration parsers build the source model; Semgrep supplies supported static rule findings; indexed search, neighbors and call-path retrieval find relevant evidence; hash checks and citation validation preserve traceability. Local checkpoints and compatible assessment caches preserve paid work. No application execution or live attack tools are used.

## 1. Establish scope and assumptions

Choose the repositories that receive the primary review. Other loaded repositories remain available as supporting context. Record the deployment profile, expected users, identities and trust boundaries. Treat configuration as evidence of intended deployment; retain explicit assumptions where actual deployment is unknown.

## 2. Build once; investigate from the saved graph

Index operations, callers, services, workers, stores and configuration. Link relationships only where evidence supports them. Reuse the saved graph while source hashes remain valid. A repository is a code boundary, not automatically a trust boundary.

## 3. Follow two review paths

**Threat modeling:** automatically organize selected operations into manageable sections. Prioritize external entry points, follow their internal paths and controls, and assess every operation against all six STRIDE categories. Identify the actor, required access, affected asset and trust transition. Internal services and workers remain part of the investigation when they support the selected path.

**CWE and security analysis:** run Semgrep on source files for supported rules, then use model source review and graph context for the requested weakness areas and additional security concerns. Keep scanner findings and model findings traceable. A CWE is a classification, not proof of a vulnerability; an unmapped security concern remains reportable. Unsupported languages, missing rule coverage and incomplete reviews stay visible.

## 4. Retrieve evidence; reuse applicable control analysis

Follow callers, authorization policies, middleware, service bindings, storage access and deployment configuration. Retrieve hash-checked code windows. Group related cases when their evidence and response sizes permit, and use the configured parallel worker limit. Shared controls can inform several cases only when their applicability to each path is established. Local caching reuses compatible validated assessments without gateway caching.

## 5. Challenge the conclusion

Evaluate the entry point, sensitive operation, applicable protections and counterevidence. Follow an exact missing binding when the graph can answer it. In automatic section threat modeling, supported cases receive a separate challenge before completion. CWE candidate assessment is a separate review action; a scanner match alone has not passed this assessment.

Use four clear outcomes:

- **Supported conditional threat:** the code supports the path; state the deployment condition and the required fix.
- **Ruled out for this path:** cite the control or counterevidence that prevents this proposed attack.
- **No scenario identified in this reviewed scope:** record what was examined and the category conclusion.
- **Specific unresolved question:** identify the missing implementation or binding and the next action; do not call the section complete.

## 6. Publish decisions a security reviewer can use

Lead with the threat, actor, affected operation, impact, evidence, applicability and developer action. Put full citations and detailed reasoning behind the summary. Show the STRIDE matrix and CWE summary alongside actual review coverage. Link reviewer questions to the conclusions they would change—for example, whether a route is reachable by an ordinary authenticated user.

**A completed section is a completed static review of its stated scope.** It is not proof of runtime exploitability, verified deployment, compliance, or security of unreviewed repositories. A scenario may be conditional and still actionable: explain exactly when it applies and when an established control prevents that path.

## Save and continue

Persist graph references, completed decisions, usage and section progress locally. Large checkpoints use a small index plus separate integrity-checked records. Compatible completed work is retained across restart; failed saves stop work instead of silently losing progress. Reviewers can export completed sections before the remaining system finishes.

```mermaid
flowchart TD
    A[Scope and deployment assumptions] --> B[Saved source and configuration graph]
    B --> C[Automatic section planner]
    R[Repository source files] --> D[Semgrep CWE checks]
    B --> E[Model CWE source review]
    C --> F[STRIDE: all six categories per operation]
    D --> G[CWE and security candidates]
    E --> G
    F --> H[Graph-guided evidence and control investigation]
    G --> H
    H --> I[Assessment and counterevidence]
    I --> J[Separate challenge for section threat conclusions]
    J --> K[Threat report and STRIDE matrix]
    I --> L[CWE findings and code evidence report]
    I -. Exact missing evidence .-> H
    K --> M[Reviewer decisions and targeted deployment questions]
    L --> M
    M -. Updated assumptions or evidence .-> A
    H --> N[Local checkpoints and compatible assessment cache]
```
