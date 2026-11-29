/* Local static threat-model workspace. All source and reviewer text is escaped. */
(() => {
  const e = (v) =>
    String(v ?? "").replace(
      /[&<>"']/g,
      (c) =>
        ({
          "&": "&amp;",
          "<": "&lt;",
          ">": "&gt;",
          '"': "&quot;",
          "'": "&#39;",
        })[c],
    );
  let model,
    api,
    download,
    notify,
    update,
    s,
    startReview,
    validateThreats,
    stopReview,
    openExploration,
    providerAvailable = false,
    jobState = { status: "idle" },
    requestBudget = 12,
    reviewScope = 'system',
    scopePreview,
    scopePreviewSequence = 0,
    repositoryDraft,
    repositoryDraftKey,
    repositoryScopeSaving = false,
    showAllDeploymentQuestions = false,
    deploymentClaimCount = 20,
    decisionQuestionCount = 20,
    reviewWorkers = 2,
    runUntilComplete = false,
    tokenTarget = "",
    threatIndex = new Map(),
    selected = "",
    view = "system",
    level = "system",
    lens = "identity",
    focus = "",
    actor = "",
    query = "",
    threatType = "scenarios",
    accessScope = "all",
    includeUnresolvedAccess = true,
    categoryFilter = "",
    dispositionFilter = "",
    page = 0,
    saving = false,
    diagramSequence = 0,
    showUnresolved = false,
    showSupporting = false,
    bundleIds = [],
    diagramZoom = 0,
    gapQuery = "";
  const root = document.getElementById("workspace");
  const kinds = [
    "components",
    "entities",
    "assets",
    "securityControls",
    "flows",
    "domains",
    "boundaries",
    "actors",
    "threats",
  ];
  const titles = {
    components: "Components",
    entities: "External entities",
    assets: "Data assets",
    securityControls: "Control register",
    flows: "Data flows",
    domains: "Trust domains",
    boundaries: "Trust boundaries",
    actors: "Threat actors",
    threats: "Threat register",
  };
  const fields = {
    components: {
      name: "Name",
      type: ["source-group", "process", "store", "broker", "gateway"],
      description: "Description",
      repositories: "@repositories",
      interfaceIds: "@interfaces",
      evidenceIds: "@evidence",
    },
    entities: {
      name: "Name",
      type: ["external", "unknown"],
      description: "Description",
      interfaceIds: "@interfaces",
      evidenceIds: "@evidence",
    },
    assets: {
      name: "Name",
      description: "Sensitivity and business impact",
      evidenceIds: "@evidence",
    },
    securityControls: {
      name: "Name",
      description: "Control purpose and limitations",
      interfaceIds: "@interfaces",
      flowIds: "@flows",
      evidenceIds: "@evidence",
      counterEvidenceIds: "@evidence",
    },
    flows: {
      name: "Operation",
      source: "@node",
      target: "@node",
      protocol: "Protocol",
      callerIdentity: "Caller identity",
      calleeIdentity: "Callee identity",
      credentialType: "Credential type",
      authorization: "Authorization decision",
      assumptions: "Assumptions",
      controlIds: "@securityControls",
      data: "Data transferred",
      controls: "Controls and enforcement",
      interfaceIds: "@interfaces",
      assetIds: "@assets",
      evidenceIds: "@evidence",
    },
    domains: {
      name: "Name",
      dimension: [
        "identity",
        "privilege",
        "network",
        "execution",
        "data-ownership",
        "third-party",
      ],
      description: "Trust assumptions",
      memberIds: "@nodes",
      parentId: "@domain",
      evidenceIds: "@evidence",
    },
    boundaries: {
      name: "Name",
      dimension: [
        "identity",
        "privilege",
        "network",
        "execution",
        "data-ownership",
        "third-party",
      ],
      sourceDomainId: "@domain",
      targetDomainId: "@domain",
      before: "Authority before crossing",
      after: "Authority after crossing",
      enforcement: "Enforcement location and limitations",
      flowIds: "@flows",
      evidenceIds: "@evidence",
    },
    actors: {
      name: "Actor profile",
      startingAccess: "Initial access assumption",
      accessClassification: ["unresolved", "external", "internal", "mixed"],
      objectives: "Objectives and targeted assets",
      excludedCapabilities: "Excluded capabilities",
      entryIds: "@nodes",
      evidenceIds: "@evidence",
    },
    threats: {
      name: "Threat title",
      scenario: "Threat statement",
      categories: "@categories",
      actorIds: "@actors",
      interfaceIds: "@interfaces",
      flowIds: "@flows",
      boundaryIds: "@boundaries",
      asset: "Targeted asset and impact",
      prerequisites: "Prerequisites",
      controls: "Existing controls and counterevidence",
      mitigation: "Mitigation",
      assumptions: "Assumptions",
      counterEvidenceIds: "@evidence",
      controlIds: "@securityControls",
      evidenceIds: "@evidence",
    },
  };
  const refLabels = {
    type: "Object type",
    dimension: "Trust dimension",
    controlIds: "Linked controls",
    counterEvidenceIds: "Counterevidence",
    sourceDomainId: "Source trust domain",
    targetDomainId: "Destination trust domain",
    repositories: "Source repositories",
    interfaceIds: "Interfaces",
    evidenceIds: "Supporting evidence",
    source: "From component or entity",
    target: "To component or entity",
    memberIds: "Domain members",
    parentId: "Parent trust domain",
    entryIds: "Entry points",
    flowIds: "Affected flows",
    actorIds: "Threat actors",
    accessClassification: "Actor access classification",
    boundaryIds: "Trust boundaries",
    assetIds: "Data assets",
    categories: "STRIDE categories",
  };
  function all() {
    return kinds.flatMap((k) => s[k].map((r) => ({ ...r, kind: k })));
  }
  function find(id) {
    return (
      all().find((r) => r.id === id) ||
      s.matrix
        .flatMap((r) =>
          r.cells.map((c) => ({
            ...c,
            name: r.name + " · " + c.category,
            kind: "cell",
          })),
        )
        .find((c) => c.id === id)
    );
  }
  function refs(ids) {
    return (ids || []).map((id) => {
      const v = model.evidence.find((v) => v.id === id);
      return v ? `${v.repository}/${v.path}:${v.line} · ${v.basis}` : id;
    });
  }
  function names(ids) {
    return (ids || [])
      .map(
        (id) =>
          (find(id)?.reference ? find(id).reference + " · " : "") +
          (find(id)?.name || id),
      )
      .join("; ");
  }
  const option = (id, label, chosen) =>
    `<option value="${e(id)}" ${chosen ? "selected" : ""}>${e(label)}</option>`;
  function savedRepositorySelection() {
    const scope = model.pocScope;
    return {
      repositories: scope?.kind === 'repositories' ? [...scope.repositories].sort() : [],
      title: scope?.kind === 'repositories' ? scope.title : 'Selected repository review',
      profile: scope?.profile || 'Declared code and configuration; deployed exposure unverified',
      reviewDepth:scope?.reviewDepth || 'all-subjects',
    };
  }
  function repositorySelection() {
    const key = JSON.stringify([model.modelRevision, model.pocScope?.id]);
    if (key !== repositoryDraftKey) {
      repositoryDraftKey = key;
      repositoryDraft = savedRepositorySelection();
    }
    return repositoryDraft;
  }
  function repositoryScopeDirty() {
    return JSON.stringify(repositorySelection()) !== JSON.stringify(savedRepositorySelection());
  }
  function repositoryScopeBlocked() {
    return repositoryScopeSaving || repositoryScopeDirty() || (reviewScope === 'poc' && !model.pocScope);
  }
  function scopePreviewKey() {
    return JSON.stringify([model.modelRevision, reviewScope, reviewScope === 'poc' ? model.pocScope?.id : null]);
  }
  function currentScopePreview() {
    return scopePreview?.key === scopePreviewKey() ? scopePreview : {state: 'idle'};
  }
  function scopePreviewContent() {
    if (repositoryScopeDirty()) return '<p>Save or discard repository changes before previewing the planned work.</p>';
    const preview = currentScopePreview();
    if (preview.state === 'loading') return '<strong>Preparing the saved scope…</strong><p>Reading the existing graph. No model call is being made.</p>';
    if (preview.state === 'error') return `<strong>Scope preview failed</strong><p>${e(preview.error)}</p><p>Use Preview saved scope to retry. No model call was made.</p>`;
    if (preview.state !== 'ready') return '<p>Preview the scope for the next run. Saving a selection does not start review.</p>';
    const p = preview.plan;
    if (preview.kind === 'deep') return `<h4>Deep code-path scope preview</h4><p>${e(p.batches)} review packets · ${e(p.repositories)} repositories · ${e(p.obligations)} obligations · ${e(p.gaps)} context gaps · ${e(p.oversizedRecords)} oversized records.</p><p>No model call was made. This plan is separate from saved review progress.</p>`;
    const primary = p.scope.poc?.repositories, support = p.scope.poc?.supportingRepositories;
    return `<h4>${primary ? 'Selected repositories' : p.scope.poc ? 'Selected operations' : 'System threat model'} · scope preview</h4>
      ${primary ? `<p><strong>Review:</strong> ${e(primary.join(', '))}</p><p><strong>Supporting evidence:</strong> ${e(support?.join(', ') || 'None')}</p>` : ''}
      <p><strong>${e(p.units)} system review units · ${e(p.scope.interfaceIds.length)} in-scope interfaces</strong></p>
      <p>${primary ? 'All selected primary subjects planned; supporting and navigation records retained as context' : e(p.scope.deferredInterfaces) + ' deferred to deep review'} · ${e(p.gaps)} explicit context gaps · ${e(p.preview?.blockedObligations ?? 0)} unassigned obligations.</p>
      ${p.scope.poc?.reviewDepth==='security-features'?`<p><strong>Security-feature review:</strong> ${e(p.scope.poc.contextOnlySubjects)} helper definitions remain context-only. Discovery runs in small cohorts, then follows code and controls before expanding. Request budget includes both phases. This is not whole-repository clearance.</p>`:''}
      <p>${e(Math.round((p.preview?.packetBytes || 0) / 1024))} KiB planned metadata · ${e(p.preview?.repeatedRecordAppearances ?? 0)} repeated record appearances. Source windows add to request size; timing uses measured provider throughput.</p>
      <p>All six STRIDE categories apply. Actor access is a display filter and does not reduce this plan. No model call was made. Saved review progress above is separate.</p>`;
  }
  function scopePreviewHtml() {
    return `<section id="ws-scope-preview" class="ws-scope-preview" role="status" aria-live="polite" tabindex="-1" aria-busy="${currentScopePreview().state === 'loading'}">${scopePreviewContent()}</section>`;
  }
  function updateScopePreview() {
    const panel = root.querySelector('#ws-scope-preview');
    if (!panel) return;
    const content = scopePreviewContent();
    if (panel.innerHTML !== content) panel.innerHTML = content;
    panel.setAttribute('aria-busy', String(currentScopePreview().state === 'loading'));
  }
  function repositoryScopeHtml() {
    const draft = repositorySelection(), selected = new Set(draft.repositories);
    return `<section class="ws-repository-scope" aria-labelledby="ws-repository-heading">
      <h3 id="ws-repository-heading">Choose repositories to review</h3>
      <p>Checked repositories receive the primary STRIDE review across all six categories. Unchecked repositories stay available for supporting code and controls; they are not counted as fully reviewed.</p>
      <p class="hint">This uses the saved graph. Saving a scope does not rebuild it or start model calls.</p>
      <fieldset id="ws-repository-fields"><legend>Repository selection</legend>
        <label>Review depth<select id="ws-repo-depth"><option value="all-subjects" ${draft.reviewDepth==='all-subjects'?'selected':''}>All parsed subjects (existing mode)</option><option value="security-features" ${draft.reviewDepth==='security-features'?'selected':''}>Security features and connected controls</option></select></label>
        <div class="toolbar"><button type="button" id="ws-repo-all">Select all</button><button type="button" id="ws-repo-clear">Clear selection</button></div>
        <div class="ws-repository-list">${model.sources.map((source, index) => `<label class="ws-repository-row">
          <input type="checkbox" data-primary-repo value="${e(source.name)}" aria-labelledby="ws-repository-name-${index}" aria-describedby="ws-repository-role-${index}" ${selected.has(source.name) ? 'checked' : ''}>
          <span class="ws-repository-name" id="ws-repository-name-${index}">${e(source.name)}</span>
          <span class="ws-repository-role" id="ws-repository-role-${index}">${selected.has(source.name) ? 'Review' : 'Supporting evidence'}</span>
        </label>`).join('')}</div>
        <p id="ws-repository-count" role="status"></p>
        <div class="ws-repository-fields"><label>Review title<input id="ws-repo-title" maxlength="240" value="${e(draft.title)}"></label>
        <label>Deployment assumption<input id="ws-repo-profile" maxlength="240" value="${e(draft.profile)}"></label></div>
      </fieldset>
      <div class="toolbar"><button id="ws-save-repositories">Save repository scope</button><button id="ws-repo-discard">Discard changes</button></div>
      <p id="ws-repository-save-status" role="status"></p>
      <p id="ws-repository-saved">${model.pocScope?.kind === 'repositories' ? '<strong>Saved for review:</strong> ' + e(model.pocScope.repositories.join(', ')) : 'No repository scope saved. Choose at least one repository, then save.'}</p>
    </section>`;
  }
  function updateRepositoryControls() {
    const panel = root.querySelector('.ws-repository-scope');
    if (!panel) return;
    const draft = repositorySelection(), dirty = repositoryScopeDirty();
    const busy = repositoryScopeSaving || ['running', 'cancelling'].includes(jobState.status);
    panel.querySelector('#ws-repository-fields').disabled = busy;
    panel.querySelector('#ws-repository-count').textContent = `${draft.repositories.length} of ${model.sources.length} repositories selected for review · ${model.sources.length - draft.repositories.length} available as supporting evidence`;
    for (const input of panel.querySelectorAll('[data-primary-repo]')) {
      input.closest('label').querySelector('.ws-repository-role').textContent = input.checked ? 'Review' : 'Supporting evidence';
    }
    const save = panel.querySelector('#ws-save-repositories');
    save.disabled = busy || !draft.repositories.length || !draft.title.trim() || !draft.profile.trim();
    save.textContent = repositoryScopeSaving ? 'Saving repository scope…' : 'Save repository scope';
    const discard = panel.querySelector('#ws-repo-discard');
    discard.hidden = !dirty; discard.disabled = busy;
    panel.querySelector('#ws-repository-save-status').textContent = repositoryScopeSaving ? 'Saving scope against the existing graph…' : dirty ? 'Unsaved changes. Save or discard before previewing or starting a review.' : model.pocScope?.kind === 'repositories' ? 'Scope saved. Preview the selected scope, then start review.' : 'Select the repositories you want to review.';
    updateScopePreview();
    const preview = root.querySelector('#ws-preview-scope');
    if (preview) { preview.disabled = busy || repositoryScopeBlocked() || currentScopePreview().state === 'loading'; preview.textContent = currentScopePreview().state === 'loading' ? 'Preparing scope…' : 'Preview saved scope'; }
    const run = root.querySelector('[data-start-review]');
    if (run) run.disabled = !providerAvailable || busy || repositoryScopeBlocked() || currentScopePreview().state === 'loading';
  }
  function render() {
    if (!model) {
      root.innerHTML =
        "<h2>System model</h2><p>Build the source graph to review the system architecture.</p>";
      return;
    }
    root.innerHTML = `<div class="section-title"><div><p class="eyebrow">SYSTEM THREAT MODEL</p><h2>${e(s.title)}</h2><p>${e(s.profile)} · ${model.aiReview?.scope?.poc?.kind==='repositories' ? model.aiReview.scope.poc.repositories.length+' primary repositories · '+s.coverage.repositories+' repositories loaded' : s.coverage.repositories+' repositories loaded'} · Static analysis</p></div><button id="ws-export">Export review package</button></div><div class="ws-status"><span>Draft</span><span>${s.flows.length} flows / candidates</span><span>${s.coverage.discoveredFlows || 0} discovered connections (${s.coverage.inferredConnections || 0} route hypotheses)</span><span>${s.coverage.unresolvedFlows} unresolved relationships</span><span>${s.coverage.pendingBoundaries} boundary decisions pending</span>${s.coverage.unavailable.length ? `<strong>Unavailable: ${e(s.coverage.unavailable.join(", "))}</strong>` : ""}</div><nav class="ws-tabs" aria-label="System model views">${[
      ["system", "System DFD"],
      ["actors", "Threat actors"],
      ["boundaries", "Trust boundaries"],
      ["deployment", "Deployment context"],
      ["matrix", "STRIDE matrix"],
      ["threats", "Threat register"],
      ["components", "Components"],
      ["domains", "Trust domains"],
      ["entities", "External entities"],
      ["assets", "Data assets"],
      ["securityControls", "Controls"],
      ["flows", "Flow register"],
    ]
      .map(
        ([key, label]) =>
          `<button data-view="${key}" class="${key === view ? "active" : ""}" aria-pressed="${key === view}">${label}</button>`,
      )
      .join(
        "",
      )}</nav><div id="ws-export-panel" hidden></div><div id="ws-editor" hidden></div><div class="ws-layout${view === "matrix" ? " ws-matrix-layout" : ""}"><div class="ws-main"><div id="ws-body"></div></div><aside class="ws-inspector" id="ws-inspector" aria-live="polite"></aside></div>`;
    renderBody();
    renderInspector();
  }
  let deploymentReviewer = '';
  async function saveDeployment(payload) {
    if (saving) return;
    deploymentReviewer = root.querySelector('#dc-reviewer')?.value || deploymentReviewer;
    saving = true; root.inert = true;
    try {
      const value = await api('deployment-context', { revision: s.deploymentContext.revision, ...payload });
      update(value); notify('Deployment context saved. Affected results require review; compatible results remain saved.');
    } catch (error) { notify(error.message, true); }
    finally { saving = false; root.inert = false; }
  }
  function renderDeployment(body) {
    const context = s.deploymentContext;
    if (!context) { body.textContent = 'Refresh to load deployment context.'; return; }
    const evidenceButton = id => { const item = model.evidence.find(e => e.id === id); return item ? `<button class="dc-evidence" data-deployment-evidence="${e(id)}">${e(item.repository + '/' + item.path + ':' + (item.line || item.pointer || 1))}</button>` : ''; };
    const cards = (showAllDeploymentQuestions ? context.questions : context.questions.slice(0, 3)).map(q => `<article class="dc-question"><span class="badge">${e(q.state)}</span><h3>${e(q.question)}</h3><p><strong>Current assumption or statement:</strong> ${e(q.statement)}</p><p>${e(q.why)} Affects ${q.componentIds.length} components, ${q.flowIds.length} flows, ${q.boundaryIds.length} candidate boundaries and ${q.threatIds.length} current scenarios.</p><fieldset><legend>Optional review response</legend>${q.choices.map((choice, index) => `<label class="dc-choice"><input type="radio" name="dc-${e(q.id)}" value="${index}" ${index === (q.answer?.choice || 0) ? 'checked' : ''}>${e(choice)}</label>`).join('')}</fieldset><label>Rationale or scope clarification (optional)<textarea id="dc-rationale-${e(q.id)}">${e(q.answer?.rationale || '')}</textarea></label><button data-deployment-answer="${e(q.id)}">Save response</button><details><summary>Evidence and affected conclusions</summary>${q.evidenceIds.slice(0, 3).map(evidenceButton).join('')}<p>${e(q.evidenceIds.length)} evidence references retained.</p>${[...q.threatIds.slice(0, 3), ...q.boundaryIds.slice(0, 3), ...q.flowIds.slice(0, 2)].map(id => `<button data-select="${e(id)}">${e(find(id)?.reference || find(id)?.name || id)}</button>`).join('')}</details></article>`).join('');
    body.innerHTML = `<section class="dc-header"><p class="eyebrow">ASSUMPTIONS FIRST · STATIC ONLY</p><h2>Deployment context</h2><p>Review can proceed now. These optional responses refine the model; they do not block analysis.</p><div class="toolbar"><label>Configuration profile<select id="dc-profile">${['Unconfirmed source-defined deployment', ...context.profiles].map(p => option(p, p, p === context.profile)).join('')}</select></label><button id="dc-run-system">Review system threat model</button></div><p>${e(context.profileStatus)}. Profile selection is context, not proof of deployment or a filter that hides alternative configurations.</p></section><h3>Questions affecting risk</h3><p>${context.assumptions} assumptions in use. Showing ${Math.min(showAllDeploymentQuestions ? context.questions.length : 3, context.questions.length)} of ${context.questions.length} optional questions. You can review them after STRIDE returns results.</p><label>Reviewer (required only when reporting deployment facts)<input id="dc-reviewer" autocomplete="name" value="${e(deploymentReviewer)}"></label>${cards || '<p>No deployment questions derived from collected interfaces.</p>'}${context.questions.length > 3 ? `<button id="dc-show-all">${showAllDeploymentQuestions ? 'Show fewer questions' : 'Show all questions'}</button>` : ''}<details class="dc-question"><summary>Optional configuration evidence</summary><p>Import a small JSON/XML configuration. Only recognized declaration names and its hash are retained; raw values and credentials are discarded. Imported configuration does not prove deployed settings.</p><input id="dc-artifact" type="file" accept=".json,.xml,.config,.wxs,.wxi"><button id="dc-import-artifact">Import declarations</button>${context.artifacts.map(a => `<p>${e(a.name)} · ${e(a.declarations.map(d => d.key).join(', '))}<br><small>SHA256: ${e(a.sha256)}</small></p>`).join('')}</details><details class="dc-question"><summary>Declared deployment guidance</summary><p>Import a cited guide profile (JSON, up to 32 KiB). It supplies intended deployment, not proof of active controls. Changed guidance may require affected analysis to be reviewed again; saved evidence remains available.</p><input id="dc-guidance" type="file" accept=".json"><button id="dc-import-guidance">Import guide profile</button><label>Active guide profile<select id="dc-guidance-profile"><option value="">No declared guide profile</option>${context.guidanceProfiles.map(g=>`<option value="${e(g.id)}" ${g.id===context.activeGuidanceId?'selected':''}>${e(g.title)} · ${e(g.documentVersion)} · ${e(g.mode)}</option>`).join('')}</select></label><button id="dc-select-guidance">Use guide profile</button>${context.guidance?`<p>${e(context.guidance.document)} · ${e(context.guidance.basis)}</p>${context.guidance.statements.map(r=>`<p><strong>${e(r.area)}:</strong> ${e(r.statement)}<br>${e(r.reference)}</p>`).join('')}<p>${e(context.guidance.instruction)}</p>`:''}</details><h3>Source evidence</h3><p>Source declarations, deployment status and reviewer decisions are separate. A control in a component does not prove enforcement on every route.</p><div class="table-wrap"><table><thead><tr><th>Area / component</th><th>Evidence</th><th>Deployment</th><th>Review</th></tr></thead><tbody>${context.claims.slice(0, deploymentClaimCount).map(c => `<tr><td>${e(c.area)}<br>${e(c.component)}</td><td>${c.evidenceIds.slice(0, 2).map(evidenceButton).join('')}<small>${c.evidenceIds.length} references · ${e(c.evidenceBasis?.join(', ') || c.basis)}</small></td><td>${e(c.deploymentStatus)}</td><td>${e(c.reviewDecision)}</td></tr>`).join('')}</tbody></table></div><p>Showing ${Math.min(deploymentClaimCount, context.claims.length)} of ${context.claims.length} evidence groups.</p>${context.claims.length > deploymentClaimCount ? '<button id="dc-more-evidence">Show more evidence</button>' : ''}<section id="dc-code" aria-live="polite"></section>`;
  }
  function matchesAccess(record) {
    const access = record?.access || { kind: 'unresolved' };
    return accessScope === 'all' || access.kind === accessScope ||
      (['external', 'internal'].includes(accessScope) && access.kind === 'mixed') ||
      (includeUnresolvedAccess && (access.kind === 'unresolved' || access.hasUnresolved));
  }
  function accessControls() {
    return `<div class="toolbar"><label>Actor access · display filter<select id="ws-access-scope" aria-label="Actor access">${['all','external','internal','mixed','unresolved'].map(k => option(k, k === 'all' ? 'All actor access' : k[0].toUpperCase()+k.slice(1), k === accessScope)).join('')}</select></label><label><input type="checkbox" id="ws-access-unresolved" ${includeUnresolvedAccess ? 'checked' : ''}>Include unresolved access</label></div><p class="hint">This filters displayed threats and the PDF; it does not change repositories, planned work or STRIDE categories. External and internal views include mixed actor scenarios. Classification follows actor descriptions or reviewer declarations. Full-scope coverage remains visible. PDF uses this access filter; other register filters apply on screen.</p>`;
  }
  function renderBody() {
    const body = root.querySelector("#ws-body");
    if (view === 'deployment') { renderDeployment(body); return; }
    if (view === "system") {
      const nodes = [...s.components, ...s.entities];
      body.innerHTML = `<div class="toolbar"><label>View<select aria-label="View" id="ws-level">${[
        ["context", "Context"],
        ["system", "Service DFD"],
        ["focus", "Component detail"],
      ]
        .map(([k, n]) => option(k, n, k === level))
        .join(
          "",
        )}</select></label><label>Trust lens<select aria-label="Trust lens" id="ws-lens">${["identity", "privilege", "network", "execution", "data-ownership", "third-party"].map((k) => option(k, k, k === lens)).join("")}</select></label><label>Component focus<select aria-label="Component focus" id="ws-focus"><option value="">Choose a component</option>${nodes.map((n) => option(n.id, n.name, n.id === focus)).join("")}</select></label><label>Actor path<select aria-label="Actor path" id="ws-actor"><option value="">No actor overlay</option>${s.actors.map((a) => option(a.id, a.name, a.id === actor)).join("")}</select></label></div><p class="hint">${actor ? "Conditional path under the selected access assumptions. Connectivity does not establish exploitability." : "Select a component, flow or domain to inspect its evidence."} Trust zones appear only after a domain declaration. Repository boundaries do not imply trust boundaries.</p><p id="ws-connection-status" role="status">${s.coverage.discoveredFlows ? "Matched connections are grouped by direction, protocol and security context. Select a connector to inspect its member flows." : "Incomplete DFD: no service or resource connections were matched. Inspect unresolved coverage below. Rebuild the source graph after updating to collect the new endpoint facts."}</p>${model.connectionDiscovery?.coverage ? `<p class="hint">HTTP calls with matchable destinations: ${model.connectionDiscovery.coverage.httpClients || 0} / ${model.connectionDiscovery.coverage.httpOutboundCandidates ?? "unknown"}. Matchable routes: ${model.connectionDiscovery.coverage.httpServers ?? "unknown"} / ${model.connectionDiscovery.coverage.httpInboundCandidates ?? "unknown"}.</p>` : ""}<div class="toolbar dfd-tools"><button id="ws-zoom-out" aria-label="Zoom out">−</button><button id="ws-fit">Fit diagram</button><button id="ws-zoom-in" aria-label="Zoom in">+</button><label><input id="ws-show-unresolved" type="checkbox" ${showUnresolved ? "checked" : ""}>Show unresolved peers</label><label><input id="ws-show-supporting" type="checkbox" ${showSupporting ? "checked" : ""}>Include supporting source groups</label><button data-dfd-export="svg">Export this view · SVG</button><button data-dfd-export="mermaid">Export this view · Mermaid</button></div><div id="ws-canvas" class="ws-canvas" tabindex="0" aria-label="Diagram canvas; scroll to pan"><p>Loading system diagram…</p></div>${connectionCoverageHtml()}${
        actor
          ? `<section><h3>Actor-related threats</h3>${
              s.threats
                .filter(
                  (t) =>
                    t.origin !== "review checklist" &&
                    t.actorIds.includes(actor),
                )
                .map(
                  (t) =>
                    `<button data-select="${e(t.id)}">${e(t.name)}</button>`,
                )
                .join("") ||
              "<p>No returned threat scenarios linked to this actor.</p>"
            }</section>`
          : ""
      }<div class="toolbar"><button data-new="flows">Declare flow</button><button data-new="boundaries">Add trust boundary</button><button data-new="domains">Add trust domain</button><button data-new="actors">Add actor profile</button></div><p class="hint">Scroll the canvas to pan; use zoom for labels or Fit diagram for the full view. The canvas shows up to 80 objects and 240 grouped connections. Counts disclose omissions. View exports match these filters; the complete model and registers retain all source evidence and relationships.</p>`;
      loadDiagram();
      return;
    }
    if (view === "matrix") {
      const review = model.aiReview,
        c = review?.coverage;
      const stale = review?.status === "stale";
      const reasonLabels = {
        "guidance-changed": "Analysis guidance changed",
        "prompt-changed": "Review prompt changed",
        "source-or-architecture-changed":
          "Source or architecture revision changed",
        "architecture-changed": "Architecture declarations changed",
        "methodology-changed": "Analysis methodology changed",
        "reason-not-recorded":
          "The earlier run did not record a specific stale reason",
      };
      const staleNotice = stale
        ? `<section class="ws-stale-review" role="status"><strong>Stale analysis · historical results</strong><p>${e((review.staleReason?.causes || ["reason-not-recorded"]).map((code) => reasonLabels[code] || reasonLabels["reason-not-recorded"]).join("; "))}.</p><p>${(review.threats || []).length} prior threat scenario${(review.threats || []).length === 1 ? "" : "s"} and ${c?.completedBatches || 0} previously completed packet${c?.completedBatches === 1 ? "" : "s"} are retained for reference. Current valid completed packets: 0. Historical scenarios are not current coverage; run STRIDE to revalidate them.</p></section>`
        : "";
      const lastFailure = review?.lastRunFailure;
      const failureNotice = lastFailure
        ? `<section class="ws-last-review-failure" role="alert"><strong>Latest STRIDE attempt failed${lastFailure.stage === "before-review-checkpoint" ? " before the first review checkpoint" : ""}</strong><p>${e(lastFailure.code)} · ${e(lastFailure.action)}</p><p>Saved prior results remain below. Export errors for the failure stage and timestamp.</p></section>`
        : "";
      const stageRows = !stale && review?.reviewOrder?.stages;
      const stagePanel = `<section class="ws-review-order"><h3>External interfaces first</h3><p>Review declared external interfaces, potential external entry points, their internal paths, remaining internal actors and boundaries, then supporting/test code. Unknown exposure stays high priority without being labeled internet-facing. ${review?.reviewScope === "system" ? "System stages proceed in priority order. Isolated failed units remain visible while later stages are reviewed; repeated failures still stop the run." : "Each stage settles before the next starts; failed stages keep later work pending."}</p>${stageRows ? `<table><thead><tr><th>Review stage</th><th>Completed / planned</th><th>Failed</th><th>Pending</th></tr></thead><tbody>${stageRows.map((stage) => `<tr><th>${e(stage.label)}<small>${e(stage.description)}</small></th><td>${stage.completed} / ${stage.total}</td><td>${stage.failed}</td><td>${stage.pending}</td></tr>`).join("")}</tbody></table><p>Counts are packets, not confirmed exposure or approved trust boundaries. Shared packets can include supporting context.</p>` : `<p>Current stage coverage is not available yet. Start a review to prepare the plan; historical counts are not current coverage.</p>`}</section>`;
      body.innerHTML = `${accessControls()}${failureNotice}${staleNotice}<p class="callout">System threat modeling reviews connected flows, entry points, workers, stores and controls first. Deployment assumptions let review proceed without answering questions. Deep code-path coverage remains separately selectable.</p><p class="hint">${model.aiReview ? `Saved results shown: ${model.aiReview.reviewScope === 'system' ? (model.aiReview.scope?.poc ? (model.aiReview.scope.poc.kind==='section'?'Automatic section — ':model.aiReview.scope.poc.kind==='repositories'?'Selected repositories — ':'Scoped POC — ')+e(model.aiReview.scope.poc.title) : 'System threat model') : 'Deep code-path STRIDE'}.` : 'No saved STRIDE results.'} The scope selector controls the next action. Each scope retains its compatible completed work.</p><p class="hint ws-saved-coverage">${model.aiReview?.reviewScope === 'system' ? `Saved review coverage: ${model.aiReview.scope.interfaceIds.length} review subjects; ${model.aiReview.scope.deferredInterfaces} other graph records remain outside primary review. This is not whole-codebase clearance.` : ''}</p>${automaticSectionsHtml()}${repositoryScopeHtml()}<details><summary>Advanced: select individual operations (JSON)</summary><p>Import a scope JSON with title, profile and operations (repository, pathContains, optional operationContains). Only matching inbound operations are reviewed; supporting code remains available across selected clones. A POC automatically assesses saved scenarios after STRIDE packets finish. Unresolved evidence remains explicit.</p><input id="ws-poc-file" aria-label="POC scope file" type="file" accept=".json"><button id="ws-import-poc">Save POC scope</button><p>${e(model.pocScope?.kind !== 'repositories' && model.pocScope ? model.pocScope.title + ' · ' + model.pocScope.interfaceIds.length + ' primary interfaces · profile assumption: ' + model.pocScope.profile : 'No operation-only scope saved')}</p></details>${model.aiReview?.scope?.poc && model.aiReview.scope.poc.kind!=='repositories' && model.aiReview.scope.poc.kind!=='section' ? `<section class="callout"><h3>POC code conclusions</h3><p>${e(Object.entries(s.threats.filter(t=>t.origin==='analysis').reduce((a,t)=>{const k=t.validation?.assessment || 'not-assessed';a[k]=(a[k]||0)+1;return a;},{})).map(([k,n])=>n+' '+k).join(' · ') || 'No scenarios returned')}</p><p>STRIDE packet coverage, code conclusions, deployment assumptions and reviewer acceptance are separate. Needs-context and unassessed scenarios are not complete. Review resumes saved compatible work.</p></section>` : ''}${featureDecisionsHtml()}${priorityThreatsHtml()}${stagePanel}<div class="ws-analysis"><div><strong>${stale ? "Historical packet counts · " : ""}${s.analysisStatus?.state === "failed" ? "STRIDE analysis failed · " : s.analysisStatus?.state === "partially-analyzed" ? "Partial STRIDE analysis · " : ""}${c ? `${c.completedBatches || 0} / ${c.totalBatches || 0} batches completed · ${c.failedBatches || 0} failed · ${c.pendingBatches || 0} pending` : "Analysis has not run"}</strong><p>${e(review?.stopReason === "request-budget" && !c?.failedBatches ? "Request limit reached successfully. Continue STRIDE analysis to review the remaining packets; completed results are retained." : review?.error || "Review the selected source evidence and declared interactions. Completed requests do not establish semantic completeness.")}</p>${!providerAvailable ? "<p>Start Synthesis with a configured provider and key to enable analysis. Connection details are shown in Sources.</p>" : ""}</div><div class="toolbar"><label>Scope for next run<select id="ws-review-scope" ${['running', 'cancelling'].includes(jobState.status) ? 'disabled' : ''}><option value="system" ${reviewScope === 'system' ? 'selected' : ''}>System threat model</option><option value="poc" ${reviewScope === 'poc' ? 'selected' : ''}>${model.pocScope?.kind==='repositories'?'Selected repositories':'Scoped POC'}</option><option value="deep" ${reviewScope === 'deep' ? 'selected' : ''}>Deep code-path STRIDE</option></select></label><button id="ws-preview-scope">Preview saved scope</button><label>Request budget<input id="ws-request-budget" type="number" min="1" max="100" value="${requestBudget}" ${runUntilComplete ? "disabled" : ""}></label><label>Parallel review workers<select id="ws-review-workers" ${["running", "cancelling"].includes(jobState.status) ? "disabled" : ""}>${[1, 2, 3, 4].map((v) => option(v, v, v === reviewWorkers)).join("")}</select></label><label><input id="ws-until-complete" type="checkbox" ${runUntilComplete ? "checked" : ""}>Run until complete</label><label>Token target this action (advisory)<input id="ws-token-target" type="number" min="1" step="1" placeholder="No target" value="${e(tokenTarget)}"></label><button data-start-review ${!providerAvailable || jobState.status === "running" ? "disabled" : ""}>Run or continue STRIDE analysis</button><button data-stop-review ${jobState.status === "running" && jobState.mode === "review" && jobState.reviewScope !== "sections" ? "" : "hidden"}>Stop review</button></div>${scopePreviewHtml()}</div><p id="ws-run-progress" role="status">${e(window.SynthesisReviewRun?.(model.aiReview) || "")}</p>${model.aiReview?.coverageEvidence ? `<div class="callout" role="status"><strong>Source and control review</strong><p>${e(model.aiReview.coverageEvidence.sourceWindows)} code windows supplied; ${e(model.aiReview.coverageEvidence.unresolved)} unresolved evidence items. Use Exploration to follow missing callers, controls and configuration across repositories.</p><p>ASVS requirement assessments: ${e((model.aiReview.coverageEvidence.standards || []).filter((r) => r.status === "source-supported").length)} source-supported, ${e((model.aiReview.coverageEvidence.standards || []).filter((r) => r.status === "needs-context").length)} need context, ${e((model.aiReview.coverageEvidence.standards || []).filter((r) => r.status === "not-reviewed").length)} not reviewed, ${e((model.aiReview.coverageEvidence.standards || []).filter((r) => r.status === "not-applicable").length)} marked not applicable. Counts are per packet and requirement; they do not establish ASVS compliance.</p></div>` : ""}<div class="toolbar"><button data-ws-export="pdf">Export STRIDE review · PDF</button><span class="hint">Exports the latest saved review snapshot, including partial results, threat actors and trust boundaries. In-flight requests are not included until saved.</span></div><p class="hint">Parallel workers review separate packets using the same model; they reduce waiting, not total token usage. Reduce workers if the gateway limits concurrent requests. The limit does not increase automatically. Run until complete reviews pending packets across the saved repository scope without the 100-call or elapsed-time stop. Token targets are advisory and never stop a run. Stop at any time; provider failures and repeated invalid responses require attention. In bounded mode, request budget is the maximum number of model calls for this action. A budget of 1 reviews one evidence packet, not one complete repository or the whole system. Continue to process pending packets without losing completed analysis.</p><div class="toolbar"><label>Rows<select aria-label="Rows" id="ws-row-kind">${["boundary", "flow", "component"].map((k) => option(k, k, k === (window.wsRowKind || "component"))).join("")}</select></label><label>Actor<select aria-label="Actor" id="ws-matrix-actor"><option value="">All actors</option>${s.actors.filter(matchesAccess).map((a) => option(a.id, a.name, a.id === actor)).join("")}</select></label></div><p class="hint">Partial means some interfaces in this row have completed STRIDE review; not analyzed means none have. Following a saved threat checks its evidence but does not complete the remaining STRIDE packets. Cells count returned threat scenarios. Checklist prompts are available in the cell details and do not count as threats. Empty results require a review decision. Actor filtering does not change full-model coverage.</p><div class="table-wrap ws-matrix-scroll" role="region" aria-label="STRIDE matrix scroll area" tabindex="0"><table class="ws-matrix"><thead><tr><th>Review subject</th>${["Spoofing", "Tampering", "Repudiation", "Information disclosure", "Denial of service", "Elevation of privilege"].map((c, i) => `<th><b>${"STRIDE"[i]}</b><small>${c}</small></th>`).join("")}</tr></thead><tbody>${s.matrix
        .filter((r) => r.rowKind === (window.wsRowKind || "component"))
        .filter(r => accessScope === 'all' || r.cells.some(c => c.threatIds.some(id => matchesAccess(threatIndex.get(id)))))
        .map(
          (r) =>
            `<tr><th>${e(r.name)}<small>${r.reviewedInterfaces || 0} / ${r.interfaceIds.length} interfaces reviewed</small></th>${r.cells
              .map((c) => {
                const ts = c.threatIds
                  .map((id) => threatIndex.get(id))
                  .filter((t) => t && matchesAccess(t) && (!actor || t.actorIds.includes(actor)));
                const scenarios = ts.filter(
                    (t) => t.origin !== "review checklist" && !t.metadataOnly,
                  ).length,
                  checklist = ts.length - scenarios;
                return `<td><button data-select="${e(c.id)}" class="${scenarios ? "populated" : ""}"><b>${scenarios || (c.analysisStatus === "analyzed-no-scenario" ? "0" : "—")}</b>${scenarios ? `<small>threat scenario${scenarios === 1 ? "" : "s"}</small>` : ""}<small>${actor && !scenarios && c.scenarioCount ? "No scenarios for selected actor · " : ""}${e((accessScope !== 'all' || actor) && ['scenarios-identified','context-required','analyzed-no-scenario'].includes(c.analysisStatus) ? 'Reviewed scope' : c.analysisLabel || c.state.replaceAll('-', ' '))}</small>${ts.filter(t=>t.metadataOnly).length ? `<small>${ts.filter(t=>t.metadataOnly).length} architecture questions</small>` : ''}${c.failedEvidence ? "<small>Failed packets</small>" : ""}${c.decision ? `<small>Review: ${e(c.state)}</small>` : ""}</button></td>`;
              })
              .join("")}</tr>`,
        )
        .join(
          "",
        )}</tbody></table></div>${!s.matrix.some((r) => r.rowKind === (window.wsRowKind || "component")) ? "<p>No subjects of this type. Component rows show analysis results without requiring boundary declarations.</p>" : ""}`;
      body.insertAdjacentHTML(
        "beforeend",
        `<h3>${stale ? "Historical repository review progress" : model.aiReview?.reviewScope === 'system' ? "Repository system-review progress" : "Repository review progress"}</h3>${model.aiReview?.reviewScope === 'system' ? `<p>${model.aiReview.scope.deferredInterfaces} other graph records are outside this primary review scope, including supporting navigation, and are not cleared by the counts below.</p>` : ''}<table><thead><tr><th>Repository</th><th>Reviewed interfaces</th><th>State</th></tr></thead><tbody>${(c?.repositories || model.sources.map((source) => ({ repository: source.name, reviewedInterfaces: 0, totalInterfaces: model.interfaces.filter((i) => i.repository === source.name).length, state: "not-reviewed" }))).map((r) => {
          const scoped = model.aiReview?.reviewScope === 'system' ? model.aiReview.scope.repositories.find(x => x.repository === r.repository) : null;
          const total = scoped ? scoped.inScope : r.totalInterfaces;
          const state = scoped && r.state !== 'unavailable' ? !total ? (model.aiReview.scope.poc?.kind==='repositories'?'supporting evidence only':'no system interfaces') : r.reviewedInterfaces === total ? 'submitted' : r.reviewedInterfaces ? 'partial' : 'not-reviewed' : r.state;
          return `<tr><td>${e(r.repository)}</td><td>${r.reviewedInterfaces} / ${total}</td><td>${e(state)}</td></tr>`;
        }).join("")}</tbody></table>`,
      );
      if(s.repositoryAssessment)body.insertAdjacentHTML('beforeend',`<section id="ws-repository-assessment"><h3>Six-category repository assessment</h3><p>${e(s.repositoryAssessment.interpretation)}</p><table><thead><tr><th>Category</th><th>Conclusive</th><th>Evidence gaps</th><th>Pending</th><th>Failed</th></tr></thead><tbody>${s.repositoryAssessment.rows.map(r=>`<tr><th>${e(r.category)}</th><td>${r.conclusive} / ${r.total}</td><td>${r.gaps}</td><td>${r.pending}</td><td>${r.failed}</td></tr>`).join('')}</tbody></table><details><summary>File and collection gaps (${s.repositoryAssessment.inventory?.gaps?.length||0})</summary><p>These are not complete assessments. Full scope inventory is retained in the review package.</p><ul>${(s.repositoryAssessment.inventory?.gaps||[]).slice(0,100).map(g=>`<li>${e(g.repository)} / ${e(g.path||'repository')}: ${e(g.reason)} — ${e(g.detail)}</li>`).join('')}</ul></details></section>`);
      body.insertAdjacentHTML(
        "beforeend",
        `<section id="ws-coverage">${coverageHtml(model)}</section><section id="ws-usage">${usageHtml(jobState.tokenUsage || model.tokenUsage)}</section>`,
      );
      updateRepositoryControls();
      return;
    }
    let rows = s[view] || [];
    if (view === "threats")
      rows = [...rows].sort(
        (a, b) =>
          (a.reviewPriority?.rank ?? 9) - (b.reviewPriority?.rank ?? 9) ||
          a.id.localeCompare(b.id),
      );
    const filtered = rows.filter(
      (r) =>
        JSON.stringify(r).toLowerCase().includes(query.toLowerCase()) &&
        (!['threats','actors'].includes(view) || matchesAccess(r)) &&
        (!dispositionFilter || r.reviewState === dispositionFilter) &&
        (view !== "threats" ||
          ((threatType === "all" ||
            (threatType === "checklist") ===
              (r.origin === "review checklist")) &&
            (!categoryFilter || r.categories.includes(categoryFilter)))),
    );
    page = Math.max(0, Math.min(page, Math.ceil(filtered.length / 50) - 1));
    body.innerHTML = `${['threats','actors'].includes(view) ? accessControls() : ''}${view === 'threats' ? priorityThreatsHtml() : ''}<div class="toolbar"><h3>${titles[view]}</h3>${["actors", "boundaries"].includes(view) ? "<p>Candidate profiles and boundaries are static inputs or analysis assumptions. Pending means awaiting reviewer confirmation, not a running model request. A successful STRIDE response does not automatically approve access assumptions or enforcement.</p>" : ""}${view === "threats" ? "<p>Sorted by explained review priority. Priority is not severity; deployment and exploitability require review.</p>" : ""}<input id="ws-search" type="search" aria-label="Search register" placeholder="Search names, access, evidence…" value="${e(query)}"><button data-new="${view}">Add ${view === "actors" ? "actor profile" : view === "boundaries" ? "trust boundary" : view === "threats" ? "threat scenario" : "record"}</button></div><div class="toolbar"><label>Disposition<select id="ws-disposition" aria-label="Register disposition">${[["", "All dispositions"], ...[...new Set(rows.map((r) => r.reviewState))].map((v) => [v, v.replaceAll("-", " ")])].map(([k, l]) => option(k, l, k === dispositionFilter)).join("")}</select></label>${
      view === "threats"
        ? `<label>Record type<select id="ws-threat-type" aria-label="Threat record type">${[
            ["all", "All records"],
            ["scenarios", "Threat scenarios"],
            ["checklist", "Review checklist"],
          ]
            .map(([k, l]) => option(k, l, k === threatType))
            .join(
              "",
            )}</select></label><label>Category<select id="ws-category" aria-label="STRIDE category"><option value="">All categories</option>${choices(
            "categories",
          )
            .map(([k, l]) => option(k, l, k === categoryFilter))
            .join("")}</select></label>`
        : ""
    }</div><p>${filtered.length} of ${rows.length} records · page ${page + 1} of ${Math.max(1, Math.ceil(filtered.length / 50))}</p><div class="ws-records">${
      filtered
        .slice(page * 50, page * 50 + 50)
        .map(
          (r) =>
            `<button class="ws-record" data-select="${e(r.id)}" aria-pressed="${selected === r.id}"><strong>${e(r.reference ? r.reference + " · " + r.name : r.name)}</strong>${r.reviewPriority ? `<small><b>${e(r.reviewPriority.label)}</b> · ${e(r.sourceScopes.join(", "))}</small><small>${e(r.reviewPriority.reasons.join(" "))}</small>` : ""}<span>${e(r.startingAccess || (r.before && `${r.dimension}: ${r.before} → ${r.after}`) || r.scenario || r.description || r.type || "")}</span><small>${r.origin ? e(r.origin === "review checklist" ? "Review checklist" : "Threat scenario") + " · " : ""}${e(r.basis)} · ${e(r.reviewState)}${r.decision?.owner ? " · Owner: " + e(r.decision.owner) : ""}</small></button>`,
        )
        .join("") ||
      "<p>No records. Add an evidence-supported declaration or an explicit assumption.</p>"
    }</div><div class="toolbar"><button id="ws-prev" ${page === 0 ? "disabled" : ""}>Previous</button><button id="ws-next" ${(page + 1) * 50 >= filtered.length ? "disabled" : ""}>Next</button></div>`;
  }
  function renderDecisionPath(path) {
    if(!path)return '';
    return `<section class="ws-decision-path"><h4>Actor-to-operation evidence</h4><p><strong>${e(path.actor)}</strong> · ${e(path.access)}</p><p>${e(path.pathStatus)}. ${e(path.interpretation)}</p><ol>${path.stages.map(stage=>`<li><strong>${e(stage.label)} · ${e(stage.status)}</strong><p>${e(stage.explanation)}</p>${stage.citations.map(c=>`<small>${e(c.repository)} / ${e(c.path)}:${e(c.startLine)}–${e(c.endLine)}</small>`).join('<br>')}</li>`).join('')}</ol><p>Exposure: ${e(path.declaredExposure)}<br>Runtime: ${e(path.runtime)}</p><p>Decision consistency: ${e(path.consistency.status)} — ${e(path.consistency.reason)}</p><p>Linked boundaries: ${e(path.boundaries.map(b=>`${b.reference}: ${b.name} (${b.state})`).join('; ') || 'None established for this case')}. Associations do not approve enforcement.</p></section>`;
  }
  let sectionPage=0;
  function batchSizingHtml(sizing) {
    if(!sizing)return '';
    const reasons={'calibrating-response-size':'Learning response size from an individual case','individual-case':'One case remains in this group','shared-evidence-fits':'Shared evidence fits the measured capacity','observed-validation-capacity':'Recent validation failures require a smaller group','response-capacity':'Expected response would be too large','input-size':'Source bundle would be too large','no-shared-source':'Cases do not share verified source','no-input-saving':'Combining these cases would not reduce input','isolate-validation-retry':'Retrying an unresolved case separately','safety-ceiling':'Reached the request safety ceiling'};
    return `<details><summary>Why this request has ${e(sizing.caseCount)} cases</summary><p>${e(reasons[sizing.reason] || sizing.reason)}. ${Math.round(sizing.inputBytes/1024)} KiB of evidence; estimated response ${e(sizing.estimatedOutputTokens)} / ${e(sizing.outputCeiling)} tokens, based on ${e(sizing.sampleRequests)} matching recorded responses. These are sizing estimates, not billed tokens.</p>${sizing.nextDeferred?`<p>Next case stays pending: ${e(reasons[sizing.nextDeferred.reason] || sizing.nextDeferred.reason)}.</p>`:''}</details>`;
  }
  function automaticSectionsHtml() {
    const p=model.automaticSectionSummary,sections=p?.sections || [],busy=['running','cancelling'].includes(jobState.status);
    return `<section class="ws-automatic-sections"><h3>Automatic section threat modeling</h3><p><strong>Primary repositories:</strong> ${e((model.pocScope?.kind==='repositories'?model.pocScope.repositories:model.sources.map(s=>s.name)).join(', '))}</p><div id="ws-section-progress">${window.SynthesisSectionProgress?.(jobState.sectionProgress,jobState,jobState.persistence) || ''}</div><button id="ws-start-sections" ${busy || !providerAvailable?'disabled':''}>Plan and run sections automatically</button><button data-stop-review data-section-stop ${busy && jobState.mode==='review' && jobState.reviewScope==='sections'?'':'hidden'}>Stop review</button><button id="ws-refresh-sections">Refresh saved section details</button><details class="ws-section-help"><summary>How automatic section review works</summary><p>Start once. Synthesis chooses small sections from the saved graph, follows supporting code, resolves threats and assesses all six categories before publishing each section. No operation-selection approval is needed. The saved repository selection limits primary subjects; unsaved checkbox changes do not alter this run. Other loaded repositories remain supporting context.</p><p>Source sharing must be enabled in Sources. Request sizes adapt to shared source, evidence size and measured response capacity. Unresolved cases retry separately. Related threats retain separate path decisions and challenges. Compatible assessments are cached locally; no gateway caching is required. Stop preserves checkpoints. Unresolvable code remains blocked; it is never labeled complete.</p></details>${p?`<h4>Saved section details</h4><p class="hint">This table is a saved snapshot. Use Refresh saved section details to update it; live run counts appear above. ${p.primaryOperations} primary operations.${p.stale?' Context changed; saved results need revalidation.':''}</p>${p.run?.cacheNotice?`<p>${e(p.run.cacheNotice)}</p>`:''}<div class="table-wrap"><table><thead><tr><th>Section / operations</th><th>State</th><th>Evidence / report</th></tr></thead><tbody>${sections.slice(sectionPage*20,(sectionPage+1)*20).map(s=>`<tr><td>${e(s.title)}<details><summary>${s.interfaceIds.length} operations</summary>${s.operations.map(o=>`<p>${e(o.name)}</p>`).join('')}</details></td><td>${e(s.status)}${s.status==='running'&&s.phase?' · '+e(s.phase):''}<br>${s.calls || 0} requests · ${(s.reportedTokens || 0).toLocaleString()} reported tokens<br>${s.batchedRequests || 0} requests batched related threats · ${s.caseAssessments || 0} case assessments/challenges${batchSizingHtml(s.batchSizing)}<br>${s.localCacheHits || 0} local assessments reused · ${Math.round((s.inputBytesRemoved || 0)/1024)} KiB duplicate input avoided<br>${s.completion?s.completion.categories.filter(c=>c.complete).length+'/6 categories':''}</td><td>${s.status!=='pending'?`<button data-section-pdf="${e(s.id)}">Export section · PDF</button>`:''}${s.completion?.blockers?.length?`<details><summary>Why not complete</summary>${s.completion.blockers.map(b=>`<p>${e(b)}</p>`).join('')}</details>`:''}</td></tr>`).join('')}</tbody></table></div><button id="ws-sections-prev" ${!sectionPage?'disabled':''}>Previous sections</button><button id="ws-sections-next" ${(sectionPage+1)*20>=sections.length?'disabled':''}>Next sections</button>`:''}</section>`;
  }
  function featureDecisionsHtml() {
    const features=s.featureReview?.features || [], questions=s.deploymentDecisionQuestions || [];
    const run=model.featureReviewRun?.scopeId===model.aiReview?.scope?.poc?.id?model.featureReviewRun:null;
    return `<section class="ws-feature-decisions"><h3>Feature decisions</h3><p>${e(s.featureReview?.interpretation || 'Save a scope and run STRIDE to build feature decisions.')}</p>${run?`<p><strong>Feature workflow:</strong> ${e(run.phase)} · ${e(run.status)} · ${e(run.discoveryCalls)} discovery requests · ${e(run.engineeringCalls)} engineering requests · ${e(run.reportedTokens || 0)} reported tokens · ${e(run.unknownUsageRequests || 0)} requests with unknown usage · ${e(run.stopReason || 'in progress')}. Unresolved cases remain incomplete.</p>`:''}<div class="table-wrap"><table><thead><tr><th>Operations / source</th><th>Investigation progress</th>${['S','T','R','I','D','E'].map(c=>`<th>${c}</th>`).join('')}</tr></thead><tbody>${features.slice(0,40).map(f=>`<tr><td>${e(f.name)}<br>${e(f.repository)} / ${e(f.path)}<details><summary>${f.operations.length} named operations</summary>${f.operations.slice(0,40).map(o=>`<p>${e(o.name)}</p>`).join('')}${f.operations.length>40?'<p>Showing the first 40 names. The complete subject list remains in the technical export.</p>':''}</details></td><td>${f.reviewedOperations}/${f.interfaceIds.length} operations with review results<br>${f.supported} supported threats<br>${f.ruledOut} ruled-out paths<br>${f.investigations} investigations<br>${f.conditions} deployment questions</td>${f.categories.map(c=>`<td>${e(c.state)}<br>${c.decided}/${c.total} decisions</td>`).join('')}</tr>`).join('')}</tbody></table></div>${features.length>40?`<p>Showing 40 of ${features.length} feature groups. Full coverage remains in the technical export.</p>`:''}<details><summary>Deployment decisions for the reviewer · ${questions.filter(q=>!q.answer||q.answer.answer==='unknown').length} unanswered</summary><p>These answers record deployment or intended access. They do not change the code assessment, verify runtime or approve a trust boundary.</p>${questions.slice(0,decisionQuestionCount).map(q=>`<form data-deployment-question="${e(q.id)}"><h4>${e(q.question)}</h4><p>${e(q.title)}</p><p>Profile: ${e(q.profile)}<br>${e(q.conditionStatus)}<br>Yes: ${e(q.ifYes)}<br>No: ${e(q.ifNo)}</p>${q.answer?`<p>Recorded ${e(q.answer.answer)} by ${e(q.answer.reviewer)}: ${e(q.answer.rationale)}<br>${e(q.consequence)}</p>`:''}<label>Answer<select name="answer"><option value="unknown">Unknown</option><option value="yes">Yes</option><option value="no">No</option></select></label><label>Reviewer<input name="reviewer" maxlength="200" required></label><label>Basis for this answer<textarea name="rationale" maxlength="2000" required></textarea></label><button ${['running','cancelling'].includes(jobState.status)?'disabled':''}>Save deployment answer</button></form>`).join('')}${questions.length>decisionQuestionCount?`<button type="button" id="ws-more-decision-questions">Show more deployment questions (${questions.length-decisionQuestionCount} remaining)</button>`:''}</details><button data-ws-export="threat-technical-html">Export complete technical review · HTML</button></section>`;
  }
  function priorityThreatsHtml() {
    const current = (s.threats || []).filter(t => t.origin === 'analysis' && t.reviewState !== 'stale' && !t.metadataOnly && !t.followUpKind && t.validation?.assessment !== 'ruled-out' && matchesAccess(t)).sort((a,b) => a.reviewPriority.rank - b.reviewPriority.rank || a.id.localeCompare(b.id));
    if (!current.length) return '';
    const supported = current.filter(t => t.outcome?.kind === 'supported');
    const investigations = current.filter(t => t.outcome?.kind === 'investigation');
    const busy = ['running','cancelling'].includes(jobState.status);
    return `<section class="ws-priority-panel"><h3>Priority threats</h3><p>Only individually supported threats appear here. Open code questions are investigation tasks below; category-level completion does not validate each scenario.</p>${supported.length ? '' : '<p>No current individually supported threats. Returned hypotheses require source assessment before remediation decisions.</p>'}<div class="ws-priority-cards">${supported.slice(0,6).map(t => `<button class="ws-priority-card" data-select="${e(t.id)}"><strong>${e(t.reference)} · ${e(t.name)}</strong><span class="ws-validation-badge">${e(t.categoryAssessment ? 'STRIDE: ' + t.categoryAssessment.status : t.sourceConclusion?.status || t.validation?.assessment || 'not-assessed')}</span>${t.categoryAssessment ? `<small>Independent check: ${e(t.validation?.assessment || 'not-assessed')}</small>` : ''}<p>${e(t.sourceConclusion?.statement || t.validation?.engineering?.conclusion || t.analysis?.impact || t.asset)}</p><small>Actor: ${e((t.actorIds || []).map(id => s.actors.find(a => a.id === id)?.name).filter(Boolean).join(', '))}</small><small>${t.boundaryIds?.length || 0} candidate trust crossings · ${t.evidenceIds?.length || 0} source references</small></button>`).join('')}</div><details><summary>Investigations requiring code · ${investigations.length}</summary><p>These are analysis tasks, not established vulnerabilities. Follow the cited path and controls; ask reviewers only for deployment or intended-access decisions.</p>${investigations.map(t=>`<button class="ws-record" data-select="${e(t.id)}"><strong>${e(t.reference)} · ${e(t.name)}</strong><span>${e(t.investigationAction)}</span></button>`).join('')}</details><details><summary>Validate saved threats against code and controls</summary><p>Reuses the saved graph. Searches named controls across selected repositories, reads hash-checked source windows and records counterevidence. Checks the entry, sensitive operation, connected path and applicable controls. Produces a code conclusion plus deployment questions with the consequence of each answer. Original STRIDE results stay intact. Each scenario has up to three evidence rounds plus a critical check (at most four requests); unresolved code remains incomplete.</p><label><input type="checkbox" id="ws-validation-source">Send redacted source windows to the configured provider</label><label>Scenario scope<select id="ws-validation-scope"><option value="priority">Top six priorities</option><option value="all">All current source-referenced scenarios (all actor access)</option></select></label><label>Model requests<input id="ws-validation-budget" type="number" min="1" max="100" value="6"></label><label><input id="ws-validation-continuous" type="checkbox">Continue across saved scenarios (maximum four requests each)</label><button data-validate-threats="all" ${busy || !providerAvailable ? 'disabled' : ''}>Validate saved threats</button><button data-stop-validation ${busy && jobState.mode === 'threat-validation' ? '' : 'hidden'}>Stop validation</button><p>${e(model.threatValidation ? `${model.threatValidation.callsThisRun} requests in last action · ${model.threatValidation.assessmentCounts?.assessed ?? 'unknown'} / ${model.threatValidation.candidateCount} selected scenarios assessed · ${model.threatValidation.assessmentCounts?.needsCodeContext ?? 'unknown'} need code evidence · ${model.threatValidation.assessmentCounts?.failed ?? 0} failed. Deployment assumptions remain separate from code conclusions.` : 'No independent threat validation has run.')}</p></details></section>`;
  }
  function connectionCoverageHtml() {
    const gaps =
      s.coverage.connectionGaps || model.connectionDiscovery?.gaps || [];
    const byInterface = new Map(model.interfaces.map((i) => [i.id, i]));
    const byEvidence = new Map(model.evidence.map((v) => [v.id, v]));
    const rows = gaps.map((g) => {
      const i = byInterface.get(g.interfaceId),
        ev = byEvidence.get(i?.evidence?.[0]);
      return {
        ...g,
        item: i
          ? {
              ...i,
              component:
                s.components.find((c) => c.interfaceIds.includes(i.id))?.id ||
                i.component,
            }
          : i,
        location: ev ? `${ev.repository}/${ev.path}:${ev.line}` : g.interfaceId,
      };
    });
    const filtered = rows.filter((g) =>
      `${g.location} ${g.reason}`
        .toLowerCase()
        .includes(gapQuery.toLowerCase()),
    );
    const counts = s.coverage.architecture || {};
    return `<details id="ws-unresolved"><summary>Connection coverage · ${gaps.length} resolution gaps · ${s.coverage.unresolvedFlows} unresolved relationships</summary><p>${counts.candidateProcesses || 0} candidate processes/resources · ${counts.sourceGroups || 0} source groups · ${counts.nonProductionGroups || 0} test/generated groups · ${counts.hostAssociations || 0} candidate host associations · ${counts.backgroundWorkers || 0} background worker candidates · ${counts.logicalResources || 0} logical resources. These labels do not prove deployment.</p><label>Filter unresolved locations<input id="ws-gap-search" type="search" value="${e(gapQuery)}" placeholder="Repository, file or reason"></label><p>${filtered.length} matching gaps; first 100 shown. Export errors provides a bounded diagnostic sample; complete model JSON retains all gaps.</p><div class="table-wrap"><table><thead><tr><th>Source location</th><th>Unresolved reason</th><th>Component</th></tr></thead><tbody>${filtered
      .slice(0, 100)
      .map(
        (g) =>
          `<tr><td>${e(g.location)}</td><td>${e(g.reason)}</td><td>${g.item ? `<button data-select="${e(g.item.component)}">Inspect component</button>` : "Unknown"}</td></tr>`,
      )
      .join(
        "",
      )}</tbody></table></div><p>Unknown peers remain in the flow register. Source files and test code remain in scan coverage even when excluded from this canvas.</p></details>`;
  }
  function applyZoom() {
    const canvas = root.querySelector("#ws-canvas"),
      svg = canvas?.querySelector("svg");
    if (!svg) return;
    svg.style.width = diagramZoom
      ? `${diagramZoom * 100}%`
      : `max(100%, ${svg.viewBox.baseVal.width * 0.75}px)`;
    svg.style.minWidth = "0";
    svg.style.height = "auto";
  }
  function diagramOptions() {
    return {
      level,
      lens,
      focus,
      actor,
      threat: selected,
      showUnresolved: String(showUnresolved),
      showSupporting: String(showSupporting),
    };
  }
  async function loadDiagram() {
    const seq = ++diagramSequence;
    try {
      const q = new URLSearchParams({
        level,
        lens,
        focus,
        actor,
        threat: selected,
        showUnresolved: String(showUnresolved),
        showSupporting: String(showSupporting),
      });
      const response = await fetch("/api/system-diagram?" + q, {
        headers: { "X-Synthesis-Token": window.synthesisAccessToken },
      });
      if (!response.ok) throw Error((await response.json()).error);
      const svg = await response.text();
      if (
        seq === diagramSequence &&
        view === "system" &&
        root.querySelector("#ws-canvas")
      ) {
        root.querySelector("#ws-canvas").innerHTML = svg;
        applyZoom();
      }
    } catch (error) {
      notify(error.message, true);
    }
  }
  function coverageHtml(m) {
    const c = m.diagnosticCoverage,
      review = c?.review;
    const source = c?.source?.sources || m.sources || [];
    const graph = m.sourceGraph?.coverage || {};
    return `<h3>Analysis coverage</h3>${m.analysisMethod ? `<p>Method: ${e(m.analysisMethod.version)} · STRIDE, actor access, control evidence and pinned OWASP guidance. Framework mappings require review.</p>` : ""}<p>${source.filter((s) => s.status === "read").length} / ${source.length} repositories read · ${source.reduce((n, s) => n + (s.coverage?.inspected || 0), 0)} files inspected · ${graph.parsed || 0} files parsed · ${graph.unsupported || 0} unsupported files · ${(graph.failed || 0) + (graph.syntaxErrors || 0) + (graph.limited || 0)} syntax errors, parser failures or limits.</p>${
      review
        ? `<p><strong>${review.reviewed} / ${review.total} review obligations submitted successfully</strong> · ${review.pending} pending · ${review.blocked} blocked</p><div class="table-wrap"><table><thead><tr><th>Review subject</th><th>Reviewed</th><th>Pending</th><th>Blocked</th></tr></thead><tbody>${Object.entries(
            review.byKind,
          )
            .map(
              ([kind, count]) =>
                `<tr><th>${e(kind.replaceAll("-", " "))}</th><td>${count.reviewed} / ${count.total}</td><td>${count.pending}</td><td>${count.blocked}</td></tr>`,
            )
            .join(
              "",
            )}</tbody></table></div><p>${review.gaps.length} gap records (some group multiple occurrences). ${Object.entries(
            review.gaps.reduce((counts, gap) => {
              counts[gap.kind] =
                (counts[gap.kind] || 0) +
                (gap.kind === "additional-unresolved-call-targets"
                  ? gap.count
                  : 1);
              return counts;
            }, {}),
          )
            .map(([kind, count]) => `${count} ${e(kind.replaceAll("-", " "))}`)
            .join(
              " · ",
            )}. Unresolved calls may include library calls; they are not vulnerability findings. Full locations are in the diagnostic bundle.</p>`
        : "<p>Run STRIDE analysis to create the review worklist.</p>"
    }<p class="hint">Review coverage measures submitted evidence. It does not prove that every threat was identified. Syntax paths do not establish deployed reachability or effective controls.</p><button data-ws-export="diagnostics">Download diagnostic bundle · ZIP</button><p class="hint">Includes graph metadata, source coverage, request failures and token counts. No raw source excerpts or model prose. Inspect confidential architecture metadata before sharing.</p>`;
  }
  function usageHtml(u) {
    if (!u)
      return "<h3>Token usage</h3><p>No token records available for this snapshot.</p>";
    const n = (v) =>
      v == null ? "Unknown" : Number(v).toLocaleString("en-US");
    return `<h3>Token usage</h3><p><strong>${n(u.totalTokens)} reported tokens</strong> · ${u.requests} requests · ${u.unknownRequests} with unknown totals</p><p>Latest action: ${n(u.lastRun.totalTokens)} reported tokens / ${u.lastRun.requests} requests. Includes failed responses and retries; locally reused batches make no new request.</p>${u.legacyUnmetered ? "<p>Earlier analysis has no token records. Totals cover metered requests only.</p>" : ""}<p class="hint">Input includes cache reads and writes. Cache columns are subsets. Shared requests are counted once, separately from individual repositories. Unknown usage is not zero. These are reported subtotals, not an invoice.</p><details data-usage-details="repositories"><summary>Usage by repository and shared analysis</summary><div class="table-wrap"><table><thead><tr><th>Scope</th><th>Requests</th><th>Input</th><th>Output</th><th>Cache read</th><th>Cache write</th><th>Total</th><th>Unknown</th></tr></thead><tbody>${u.groups.map((g) => `<tr><th>${e(g.label)}</th><td>${g.requests}</td><td>${n(g.inputTokens)}</td><td>${n(g.outputTokens)}</td><td>${n(g.cacheReadTokens)}</td><td>${n(g.cacheWriteTokens)}</td><td>${n(g.totalTokens)}</td><td>${g.unknownRequests}</td></tr>`).join("")}</tbody></table></div></details><details data-usage-details="attempts"><summary>Recent requests (last 50; export includes all)</summary><div class="table-wrap"><table><thead><tr><th>Batch / model</th><th>Repositories</th><th>Status</th><th>Input</th><th>Output</th><th>Total</th></tr></thead><tbody>${u.recentAttempts.map((a) => `<tr><td>${e(a.batchId)}<br>${e(a.model)}</td><td>${e(a.repositories.join(", "))}</td><td>${e(a.status)}${a.retry ? " · retry" : ""}</td><td>${n(a.usage?.inputTokens)}</td><td>${n(a.usage?.outputTokens)}</td><td>${n(a.usage?.totalTokens)}</td></tr>`).join("")}</tbody></table></div></details><button data-ws-export="usage">Token usage · CSV</button>`;
  }
  function renderInspector() {
    const out = root.querySelector("#ws-inspector"),
      r = find(selected);
    if (!r) {
      out.innerHTML =
        "<h3>Review context</h3><p>Select a diagram object or register entry to inspect its access assumptions, controls and evidence.</p><p>Legitimate external entities and threat-actor profiles are separate records.</p>";
      return;
    }
    const relatedIds =
      r.threatIds ||
      s.threats
        .filter(
          (t) =>
            t.origin !== "review checklist" &&
            (t.flowIds?.some((id) => id === r.id || bundleIds.includes(id)) ||
              t.boundaryIds?.includes(r.id) ||
              t.interfaceIds?.some((id) => r.interfaceIds?.includes(id))),
        )
        .map((t) => t.id);
    const visibleThreatIds = relatedIds.filter(
      (id) => matchesAccess(threatIndex.get(id)) && (!actor || threatIndex.get(id)?.actorIds.includes(actor)),
    );
    const linked = visibleThreatIds
      .map((id) => threatIndex.get(id))
      .filter(Boolean);
    const scenarios = linked.filter((t) => t.origin !== "review checklist");
    const checklist = linked.filter((t) => t.origin === "review checklist");
    const linkedButton = (t) =>
      `<button class="ws-linked-record" data-select="${e(t.id)}"><strong>${e(t.reference ? t.reference + " · " + t.name : t.name)}</strong><small>${e((refs(t.evidenceIds)[0] || t.id).split(" · ")[0])}</small></button>`;
    const linkedSection =
      r.kind === "cell" || linked.length > 0
        ? `<section><h4>Linked scenarios (${scenarios.length})</h4>${scenarios.map(linkedButton).join("") || `<p>${r.analysisStatus === "analyzed-no-scenario" ? "No scenario identified in analyzed evidence; reviewer assessment is still required." : "No completed scenario for this selection. Check analysis status and pending or failed packets; this is not a clean result."}</p>`}${checklist.length ? `<details class="ws-checklist"><summary>Review checklist (${checklist.length} items)</summary>${checklist.map(linkedButton).join("")}</details>` : ""}</section>`
        : "";
    const investigations = (model.securityRegister?.issues || []).filter(
      (i) =>
        i.interfaceIds.some((id) => r.interfaceIds?.includes(id)) ||
        i.evidenceIds.some((id) => r.evidenceIds?.includes(id)),
    );
    const investigationSection = investigations.length
      ? `<section><h4>Related security investigations</h4><p>Source association; this does not prove reachability along this flow.</p>${investigations
          .slice(0, 20)
          .map(
            (i) =>
              `<p><strong>${e(i.title)}</strong><br>${e(i.cwe || i.kind)} · ${e(i.assessment)}<br>${e(i.investigation?.counterEvidence || "Evidence assessment pending")}<br><button data-explore-issue="${e(i.id)}">Explore review history</button></p>`,
          )
          .join(
            "",
          )}<p>Open CWE code review → Security investigations for full evidence and exports.</p></section>`
      : "";
    const field = (title, v) =>
      v ? `<section><h4>${e(title)}</h4><p>${e(v)}</p></section>` : "";
    out.innerHTML = `${
      bundleIds.length > 1
        ? `<section><h3>Grouped connection · ${bundleIds.length} flows</h3><p>Each member retains its interfaces, source evidence and review decision.</p><div class="ws-bundle">${bundleIds
            .map((id) => s.flows.find((f) => f.id === id))
            .filter(Boolean)
            .map(
              (f) =>
                `<button data-bundle-member="${e(f.id)}">${e(f.name)}</button>`,
            )
            .join("")}</div></section>`
        : ""
    }<p class="eyebrow">${e(titles[r.kind] || "STRIDE review")}</p><h3>${e(r.reference ? r.reference + " · " + r.name : r.name)}</h3>${r.reviewPriority ? field("Review priority", r.reviewPriority.label + ": " + r.reviewPriority.reasons.join(" ") + " " + r.reviewPriority.interpretation) : ""}${r.analysisLabel ? field("Analysis status", r.analysisLabel + (r.failedEvidence ? ". Failed packets affect this subject." : "")) : ""}<span class="badge">${e(r.basis || r.state)} · ${e(r.reviewState || "review required")}</span>${field("Evidence strength", r.evidenceStatus)}${r.validation ? field('Engineering conclusion', r.validation.engineering?.conclusion) + field('Deployment decisions', s.deploymentDecisionQuestions?.filter(q=>q.threatId===r.id).map(q=>`${q.question} Yes: ${q.ifYes} No: ${q.ifNo}`).join('\n\n')) + field('Independent source assessment', r.validation.assessment) + field('Validation counterevidence', r.validation.counterEvidence) + field('Missing code evidence', r.validation.missingEvidence?.join('; ')) + field('Deployment assumptions — not verified', r.validation.deploymentAssumptions?.join('; ')) + field('Recommended code change', r.validation.remediation?.codeFix) + field('Cited source path', r.validation.trace?.map(x => `${x.role}: ${x.repository} / ${x.path}:${x.line} — ${x.reason}`).join('; ')) : ''}${r.categoryAssessment ? field('Category source assessment',r.categoryAssessment.status+': '+r.categoryAssessment.rationale)+field('Category evidence gaps',r.categoryAssessment.missingEvidence.join('; '))+field('Category deployment conditions',r.categoryAssessment.deploymentConditions.join('; ')) : ''}${renderDecisionPath(r.decisionPath)}${r.decisionPath && ['static-supported','ruled-out'].includes(r.validation?.assessment)?`<details><summary>Recheck this decision's conditions</summary><p>Uses the existing graph and up to four model requests for this case only. The old assessment remains in history; other cases and discovery are retained.</p><label><input type="checkbox" id="ws-recheck-source">Send redacted source windows for this case</label><button data-recheck-conditions="${e(r.id)}" ${!providerAvailable || ['running','cancelling'].includes(jobState.status)?'disabled':''}>Recheck conditions for this threat</button></details>`:''}${field(r.originalTitle?"Original discovery hypothesis":"Threat statement", r.scenario)}${r.actorRationale ? field('Why this actor is in scope', r.actorRationale.profiles + '. Required condition: ' + r.actorRationale.whyInScope) + field('Actor entry evidence', r.actorRationale.entryEvidence) + field('Proposed misuse path', r.actorRationale.proposedPath) + field('Actor interpretation', r.actorRationale.interpretation) : ''}${field("Actor access classification", r.access ? r.access.kind + " · " + (r.access.basis || "linked actor profiles") : "")}${field("Initial access", r.startingAccess)}${field("Objectives / impact", r.objectives || r.asset)}${field("Excluded capabilities", r.excludedCapabilities)}${field("Prerequisites", r.prerequisites)}${r.crossings?.length ? `<section><h4>Boundary crossings</h4>${r.crossings.map((c) => `<button data-select="${e(c.id)}">${e(c.reference)} · ${e(c.from)} → ${e(c.to)}</button>`).join("")}<p>Candidate crossing; the transition and enforcement require evidence review.</p></section>` : ""}${field("Trust transition", r.before ? `${r.dimension}: ${r.before} → ${r.after}` : "")}${field("Controls and enforcement", r.enforcement || r.controls)}${field("Description", r.description)}${field("Architecture classification", r.classification)}${field("Source scope", r.scope)}${field("Candidate host", r.hostCandidateId ? names([r.hostCandidateId]) : "")}${
      s.components.some((c) => c.hostCandidateId === r.id)
        ? `<section><h4>Associated source groups</h4><p>Unique project-reference ownership; deployment requires review.</p>${s.components
            .filter((c) => c.hostCandidateId === r.id)
            .map(
              (c) => `<button data-select="${e(c.id)}">${e(c.name)}</button>`,
            )
            .join("")}</section>`
        : ""
    }${field("Source repositories", (r.repositories || []).join(", "))}${field("Threat actors", names(r.actorIds))}${field("Entry points", names(r.entryIds))}${[
      ["Affected flows", r.flowIds],
      ["Trust boundaries", r.boundaryIds],
    ]
      .map(([label, ids]) =>
        ids?.length
          ? `<section><h4>${e(label)}</h4>${ids.map((id) => `<button data-select="${e(id)}">${e(names([id]))}</button>`).join("")}</section>`
          : "",
      )
      .join(
        "",
      )}${field("Transport", r.transport ? `${r.transport} in source URL; enforcement requires review` : "")}${field("Data", r.data)}${field("Boundary association", r.boundaryLinkBasis)}${field("Mitigation", r.mitigation)}${field("Attack steps", r.analysis?.attackSteps?.join(" → "))}${field("Conditional impact", r.analysis?.impact)}${field("Analysis assumptions", r.analysis?.assumptions?.join("; "))}${field("Framework mappings", r.analysis?.mappings?.map((m) => `${m.framework} ${m.id}: ${m.name} — ${m.rationale} (proposed)`).join("; "))}${field("Analysis quality", r.analysisQuality?.gaps?.join("; ") || r.analysisQuality?.semantics)}${field("Caller identity", r.callerIdentity)}${field("Callee identity", r.calleeIdentity)}${field("Credential type", r.credentialType)}${field("Authorization decision", r.authorization)}${field("Assumptions", r.assumptions)}${field("Linked controls", names(r.controlIds))}${field("Counterevidence", refs(r.counterEvidenceIds).join("; "))}${field("References requiring repair", (r.missingReferences || []).join(", "))}${linkedSection}${investigationSection}<section><h4>Supporting evidence</h4>${
      refs(r.evidenceIds)
        .map((v) => `<p class="evidence">${e(v)}</p>`)
        .join("") ||
      "<p>No source evidence attached; this claim requires review.</p>"
    }</section>${r.decision?.riskAssessment ? field("OWASP technical risk", `${r.decision.riskAssessment.status} · ${r.decision.riskAssessment.severity || "unassessed"} · ${r.decision.riskAssessment.missing?.length || 0} unknown factors · reviewer estimate`) : ""}${r.decision ? field("Review decision", `${r.decision.state}${r.decision.stale ? " (stale)" : ""} · ${r.decision.reviewer}: ${r.decision.rationale}`) : ""}<div class="toolbar"><button data-trace="${e(r.id)}">Show on DFD</button>${r.kind !== "cell" ? `<button data-edit="${e(r.id)}">Edit record</button><button data-delete="${e(r.id)}">Remove record</button>` : ""}</div>${r.sourceConclusion ? field("Source review", r.sourceConclusion.statement) + field("Condition or missing link", r.sourceConclusion.condition) + field("Next action", r.sourceConclusion.nextAction) + field("Reviewed by", r.sourceConclusion.reviewer) : ""}${r.validation?.evidence?.length ? `<details><summary>Record a cited source conclusion</summary><form id="ws-source-conclusion"><label>Conclusion<select name="status"><option value="conditional">Conditional threat</option><option value="open">Open question</option></select></label><label>What the source shows<textarea required name="statement"></textarea></label><label>Deployment condition or missing link<textarea required name="condition"></textarea></label><label>Next action<textarea required name="nextAction"></textarea></label><label>Reviewer<input required name="reviewer"></label><fieldset><legend>Supporting source windows</legend>${r.validation.evidence.map(x => `<label><input type="checkbox" name="evidenceIds" value="${e(x.id)}">${e(x.repository)} / ${e(x.path)}:${e(x.startLine)}–${e(x.endLine)}</label>`).join('')}</fieldset><button>Save source conclusion</button></form></details>` : ''}<details><summary>Record review decision</summary><form id="ws-decision"><label>Disposition<select aria-label="Disposition" name="state">${["needs-investigation", "accepted", "rejected", "mitigation-planned", "implemented-in-source", "risk-accepted", "not-applicable", ...(r.kind === "cell" ? ["reviewed-no-scenario"] : [])].map((k) => option(k, k.replaceAll("-", " "), false)).join("")}</select></label><label>Reviewer<input name="reviewer" required maxlength="200"></label><label>Rationale<textarea name="rationale" required maxlength="2000"></textarea></label><label>Mitigation owner<input name="owner" maxlength="200"></label><label>Severity assessment<select aria-label="Severity assessment" name="severity">${["unassessed", "low", "medium", "high", "critical"].map((k) => option(k, k, false)).join("")}</select></label><details><summary>OWASP technical risk factors (optional)</summary><label><input type="checkbox" name="useRiskFactors">Calculate from these factors</label><p>Leave unknown values blank. A partial assessment remains unassessed; estimates do not establish exploitability.</p>${Object.entries(
      {
        likelihood: [
          "skillLevel",
          "motive",
          "opportunity",
          "size",
          "easeOfDiscovery",
          "easeOfExploit",
          "awareness",
          "intrusionDetection",
        ],
        impact: [
          "confidentiality",
          "integrity",
          "availability",
          "accountability",
        ],
      },
    )
      .map(([group, keys]) =>
        keys
          .map(
            (key) =>
              `<label>${e(group + " · " + key.replace(/([A-Z])/g, " $1").toLowerCase())}<input type="number" min="0" max="9" step="any" name="risk.${group}.${key}" placeholder="Unknown"></label>`,
          )
          .join(""),
      )
      .join(
        "",
      )}</details><button type="submit">Save review decision</button></form><p class="hint">Local reviewer annotation. Implementation evidence does not establish runtime effectiveness.</p></details>`;
  }
  function choices(type) {
    switch (type) {
      case "repositories":
        return model.sources.map((v) => [v.name, v.name]);
      case "interfaces":
        return model.interfaces.map((v) => [
          v.id,
          `${v.repository} · ${v.operation}`,
        ]);
      case "evidence":
        return model.evidence.map((v) => [
          v.id,
          `${v.repository}/${v.path}:${v.line}`,
        ]);
      case "node":
      case "nodes":
        return [...s.components, ...s.entities].map((v) => [v.id, v.name]);
      case "domain":
        return s.domains.map((v) => [v.id, v.name]);
      case "categories":
        return [
          "Spoofing",
          "Tampering",
          "Repudiation",
          "Information Disclosure",
          "Denial of Service",
          "Elevation of Privilege",
        ].map((v) => [v, v]);
      default:
        return (s[type] || []).map((v) => [v.id, v.name]);
    }
  }
  function editor(kind, record = {}) {
    const panel = root.querySelector("#ws-editor");
    panel.hidden = false;
    panel.innerHTML = `<h3>${record.id ? "Edit" : "Add"} ${e(titles[kind])}</h3><form id="ws-record-form" data-kind="${kind}" data-id="${e(record.id || "")}"><div class="grid">${Object.entries(
      fields[kind],
    )
      .map(([key, type]) => {
        const label = e(
          refLabels[key] ||
            (typeof type === "string" && !type.startsWith("@") ? type : key),
        );
        let control;
        if (Array.isArray(type))
          control = `<select aria-label="${label}" name="${key}">${type.map((v) => option(v, v, v === record[key])).join("")}</select>`;
        else if (type.startsWith("@")) {
          const single = [
            "source",
            "target",
            "parentId",
            "sourceDomainId",
            "targetDomainId",
          ].includes(key);
          control = `<select aria-label="${label}" name="${key}" ${single ? "" : 'multiple size="4"'}>${single ? '<option value="">Choose</option>' : ""}${choices(
            type.slice(1),
          )
            .map(([id, name]) =>
              option(
                id,
                name,
                single ? record[key] === id : (record[key] || []).includes(id),
              ),
            )
            .join("")}</select>`;
        } else
          control = ["name", "protocol", "before", "after"].includes(key)
            ? `<input name="${key}" value="${e(record[key] || "")}" ${key === "name" ? "required" : ""} maxlength="2000">`
            : `<textarea name="${key}" maxlength="2000">${e(record[key] || "")}</textarea>`;
        return `<label>${e(refLabels[key] || (typeof type === "string" && !type.startsWith("@") ? type : key))}${control}</label>`;
      })
      .join(
        "",
      )}</div><p class="hint">Hold Ctrl (Windows) or Command (Mac) to select multiple references. All edits remain reviewer declarations with their supporting evidence.</p><div class="toolbar"><button type="submit">Save record</button><button type="button" id="ws-close-editor">Cancel</button></div></form>`;
    panel.scrollIntoView({ block: "nearest" });
  }
  async function save(payload) {
    if (saving) return;
    saving = true;
    root.inert = true;
    root.setAttribute("aria-busy", "true");
    notify("Saving system model…");
    try {
      const result = await api("system", { revision: s.revision, ...payload });
      update(result);
      notify(
        "System model saved. Review dependent assumptions and stale decisions.",
      );
    } catch (error) {
      notify(error.message, true);
    } finally {
      saving = false;
      root.inert = false;
      root.removeAttribute("aria-busy");
    }
  }
  root.addEventListener("click", async (event) => {
    if(event.target.closest("#ws-more-decision-questions")){decisionQuestionCount+=20;renderBody();root.querySelector(".ws-feature-decisions details")?.setAttribute("open", "");return;}
    const b = event.target.closest("button,[data-select]");
    if (!b) return;
    if(b.id==='ws-refresh-sections') {
      try {b.disabled=true;const saved=await api('sections');if(saved?.run)model.automaticSectionSummary=saved;renderBody();}
      catch(error){notify(error.message,true);b.disabled=false;}
    } else if(b.id==='ws-start-sections') {
      try {b.disabled=true;const panel=root.querySelector('#ws-section-progress');if(panel)panel.innerHTML=window.SynthesisSectionProgress?.({state:'starting'},jobState,jobState.persistence) || '';await startReview(100,{reviewScope:'sections',runUntilComplete:true,concurrency:reviewWorkers,tokenTarget:tokenTarget===''?null:Number(tokenTarget)});}
      catch(error){notify(error.message,true);b.disabled=false;}
    } else if(b.dataset.sectionPdf) {
      download('section-pdf',false,{sectionId:b.dataset.sectionPdf}).catch(error=>notify(error.message,true));
    } else if(b.id==='ws-sections-next'||b.id==='ws-sections-prev') {sectionPage+=b.id==='ws-sections-next'?1:-1;renderBody();}
    else if (b.hasAttribute('data-recheck-conditions')) {
      try {
        if(!root.querySelector('#ws-recheck-source')?.checked)throw Error('Enable source sharing for this condition recheck');
        await validateThreats({threatIds:[b.dataset.recheckConditions],includeSourceCode:true,budget:4,runUntilComplete:false,recheckConditions:true});
      } catch(error){notify(error.message,true);}
    } else if (b.hasAttribute('data-validate-threats')) {
      try {
        const candidates = s.threats.filter(t => t.origin === 'analysis' && t.reviewState !== 'stale' && !t.metadataOnly).sort((a,b) => a.reviewPriority.rank - b.reviewPriority.rank || a.id.localeCompare(b.id));
        const ids = b.dataset.validateThreats === 'all' ? (root.querySelector('#ws-validation-scope')?.value === 'all' ? candidates : candidates.slice(0,6)).map(t => t.id) : [b.dataset.validateThreats];
        const includeSourceCode = root.querySelector('#ws-validation-source')?.checked === true;
        await validateThreats({ threatIds: ids, includeSourceCode, budget: Number(root.querySelector('#ws-validation-budget')?.value || 6), runUntilComplete: root.querySelector('#ws-validation-continuous')?.checked === true });
      } catch (error) { notify(error.message, true); }
    } else if (['ws-repo-all', 'ws-repo-clear', 'ws-repo-discard'].includes(b.id)) {
      if (repositoryScopeSaving || ['running', 'cancelling'].includes(jobState.status)) return;
      const draft = repositorySelection();
      if (b.id === 'ws-repo-discard') repositoryDraft = savedRepositorySelection();
      else draft.repositories = b.id === 'ws-repo-all' ? model.sources.map(source => source.name).sort() : [];
      renderBody();
    } else if (b.id === 'ws-save-repositories') {
      if (repositoryScopeSaving || ['running', 'cancelling'].includes(jobState.status)) return;
      try {
        const draft = repositorySelection();
        if (!draft.repositories.length) throw Error('Choose at least one repository to review');
        repositoryScopeSaving = true; updateRepositoryControls();
        const result = await api('poc-scope', {modelRevision:model.modelRevision, scope:{kind:'repositories', ...draft}});
        repositoryDraftKey = undefined;
        reviewScope='poc';update(result);notify('Repository scope saved. Preview the plan before starting.');
      } catch(error){notify(error.message,true);}
      finally { repositoryScopeSaving = false; updateRepositoryControls(); }
    } else if (b.id === 'ws-import-poc') {
      try { if (repositoryScopeDirty()) throw Error('Save or discard repository changes before importing another scope'); const file=root.querySelector('#ws-poc-file').files[0]; if(!file || file.size>32768) throw Error('Choose a scope JSON under 32 KiB');
        const result=await api('poc-scope',{modelRevision:model.modelRevision,scope:JSON.parse((await file.text()).replace(/^\uFEFF/,''))});
        reviewScope='poc';update(result);notify('POC scope saved. Preview scope before starting.');
      } catch(error){notify(error.message,true);}
    } else if (b.id === 'dc-show-all') {
      showAllDeploymentQuestions = !showAllDeploymentQuestions; renderBody();
    } else if (b.id === 'dc-import-artifact') {
      const file = root.querySelector('#dc-artifact').files[0];
      if (!file || file.size > 256 * 1024) { notify('Choose a configuration file no larger than 256 KiB', true); return; }
      await saveDeployment({ action: 'artifact', name: file.name, text: await file.text() });
    } else if (b.id === 'dc-import-guidance') {
      try {
        const file=root.querySelector('#dc-guidance').files[0];
        if(!file||file.size>32768)throw Error('Choose a guide profile JSON no larger than 32 KiB');
        await saveDeployment({action:'guidance',profile:JSON.parse((await file.text()).replace(/^\uFEFF/,''))});
      } catch(error){notify(error.message,true);}
    } else if (b.id === 'dc-select-guidance') {
      await saveDeployment({action:'select-guidance',id:root.querySelector('#dc-guidance-profile').value});
    } else if (b.id === 'dc-more-evidence') { deploymentClaimCount += 20; renderBody();
    } else if (b.id === 'dc-run-system') { view = 'matrix'; reviewScope = 'system'; render();
    } else if (b.id === 'ws-preview-scope') {
      if (repositoryScopeBlocked() || currentScopePreview().state === 'loading') return;
      const key = scopePreviewKey(), sequence = ++scopePreviewSequence, kind = reviewScope;
      scopePreview = {key, state:'loading', kind}; updateRepositoryControls();
      root.querySelector('#ws-scope-preview')?.scrollIntoView({block:'nearest'});
      try {
        const plan = await api(kind === 'deep' ? 'review-plan' : 'system-review-plan?scope='+kind);
        if (key !== scopePreviewKey() || sequence !== scopePreviewSequence) return;
        scopePreview = {key, state:'ready', kind, plan};
        updateRepositoryControls();
        const panel = root.querySelector('#ws-scope-preview');
        panel?.scrollIntoView({block:'nearest'}); panel?.focus({preventScroll:true});
      } catch (error) {
        if (key === scopePreviewKey() && sequence === scopePreviewSequence) {
          scopePreview = {key, state:'error', kind, error:error.message}; updateRepositoryControls();
          root.querySelector('#ws-scope-preview')?.scrollIntoView({block:'nearest'});
        }
      }
    } else if (b.dataset.deploymentAnswer) {
      const key = b.dataset.deploymentAnswer;
      const choice = Number(root.querySelector(`input[name="dc-${key}"]:checked`).value);
      await saveDeployment({ action: 'answer', questionId: key, choice, reviewer: root.querySelector('#dc-reviewer').value, rationale: root.querySelector(`#dc-rationale-${key}`).value });
    } else if (b.dataset.deploymentEvidence) {
      try {
        const window = await api('deployment-evidence?id=' + encodeURIComponent(b.dataset.deploymentEvidence));
        const panel = root.querySelector('#dc-code');
        if (panel) { panel.innerHTML = `<h3>Verified source evidence</h3><p>Hash-checked local source; sensitive values are redacted where recognized. No model call.</p><pre>${e(window.lines.map(l => `${l.line ?? l.number}: ${l.text}`).join('\n'))}</pre>`; panel.scrollIntoView({ block: 'nearest' }); }
      } catch (error) { notify(error.message, true); }
    } else if (b.dataset.dfdExport) {
      download(b.dataset.dfdExport, false, diagramOptions()).catch((error) =>
        notify(error.message, true),
      );
    } else if (["ws-fit", "ws-zoom-in", "ws-zoom-out"].includes(b.id)) {
      const canvas = root.querySelector("#ws-canvas"),
        svg = canvas?.querySelector("svg");
      const current =
        diagramZoom ||
        Math.max(
          1,
          ((svg?.viewBox.baseVal.width || 950) * 0.75) /
            (canvas?.clientWidth || 900),
        );
      diagramZoom =
        b.id === "ws-fit"
          ? 1
          : Math.min(
              12,
              Math.max(0.5, current * (b.id === "ws-zoom-in" ? 1.25 : 0.8)),
            );
      applyZoom();
    } else if (b.dataset.bundleMember) {
      selected = b.dataset.bundleMember;
      renderInspector();
    } else if (b.dataset.view) {
      view = b.dataset.view;
      query = "";
      dispositionFilter = "";
      page = 0;
      render();
    } else if (b.dataset.select) {
      selected = b.dataset.select;
      bundleIds = (b.dataset.flowIds || "").split(" ").filter(Boolean);
      renderInspector();
      if (view === "matrix" && window.matchMedia("(max-width: 1200px)").matches)
        root.querySelector("#ws-inspector").scrollIntoView({ block: "start" });
    } else if (b.dataset.new) editor(b.dataset.new);
    else if (b.dataset.edit) {
      const r = find(b.dataset.edit);
      editor(r.kind, r);
    } else if (b.dataset.delete) {
      const r = find(b.dataset.delete);
      if (
        confirm(`Remove ${r.name}? Referenced records must be updated first.`)
      )
        await save({ action: "delete", kind: r.kind, id: r.id });
    } else if (b.dataset.trace) {
      const r = find(b.dataset.trace);
      view = "system";
      if (r.kind === "actors") actor = r.id;
      else if (["components", "entities"].includes(r.kind)) {
        focus = r.id;
        level = "focus";
      } else if (r.kind === "threats") {
        lens =
          s.boundaries.find((b) => r.boundaryIds?.includes(b.id))?.dimension ||
          lens;
        actor = "";
        focus = "";
        level = "system";
      } else if (r.kind === "flows") {
        focus = r.source;
        level = "focus";
      } else if (r.kind === "boundaries") {
        focus = s.flows.find((f) => r.flowIds.includes(f.id))?.source || "";
        level = focus ? "focus" : "system";
        lens = r.dimension;
      }
      render();
    } else if (b.id === "ws-close-editor")
      root.querySelector("#ws-editor").hidden = true;
    else if (b.id === "ws-prev") {
      page--;
      renderBody();
    } else if (b.id === "ws-next") {
      page++;
      renderBody();
    } else if (b.hasAttribute("data-start-review")) {
      try {
        if (repositoryScopeBlocked() || currentScopePreview().state === 'loading') throw Error('Save repository changes and wait for the scope preview before starting review');
        b.disabled = true;
        requestBudget = Number(root.querySelector("#ws-request-budget").value);
        await startReview(requestBudget, {
          concurrency: reviewWorkers,
          reviewScope,
          runUntilComplete,
          tokenTarget: tokenTarget === "" ? null : Number(tokenTarget),
        });
      } catch (error) {
        notify(error.message, true);
      }
    } else if (b.hasAttribute("data-stop-review") || b.hasAttribute('data-stop-validation')) {
      try {
        await stopReview();
      } catch (error) {
        notify(error.message, true);
      }
    } else if (b.id === "ws-export") {
      const panel = root.querySelector("#ws-export-panel");
      panel.hidden = !panel.hidden;
      panel.innerHTML = `<h3>Full review package</h3><p>PDF uses the current actor access filter. Other register and model exports contain the complete selected scope and revision. These diagram exports use the default service view; use Export this view on the canvas to preserve current filters. PDF opens a review report with threat scenarios, component STRIDE rows and grouped boundary records. Complete HTML retains the detailed registers and checklist prompts. Choose Print / Save as PDF to save it locally.</p><div class="toolbar">${[
        ["pdf", "Threat model · PDF"],
        ["html", "Complete HTML report"],
        ["svg", "System DFD · SVG"],
        ["mermaid", "System DFD · Mermaid"],
        ["actors", "Actor register · CSV"],
        ["boundaries", "Boundary register · CSV"],
        ["threats", "Threat register · CSV"],
        ["flows", "Flow register · CSV"],
        ["components", "Component register · CSV"],
        ["assets", "Asset register · CSV"],
        ["securityControls", "Control register · CSV"],
        ["stride", "STRIDE matrix · CSV"],
        ["json", "Complete model · JSON"],
        ["manifest", "Source manifest"],
        ["usage", "Token usage · CSV"],
        ["diagnostics", "Diagnostic bundle · ZIP"],
      ]
        .map(([k, l]) => `<button data-ws-export="${k}">${l}</button>`)
        .join("")}</div>`;
    } else if (b.dataset.wsExport)
      download(b.dataset.wsExport, false, b.dataset.wsExport === 'pdf' ? {
        accessScope, includeUnresolved: String(includeUnresolvedAccess),
      } : {}).catch((error) =>
        notify(error.message, true),
      );
  });
  root.addEventListener("keydown", (event) => {
    if (
      ["Enter", " "].includes(event.key) &&
      event.target.matches("[data-select]:not(button)")
    ) {
      event.preventDefault();
      bundleIds = (event.target.dataset.flowIds || "")
        .split(" ")
        .filter(Boolean);
      selected = event.target.dataset.select;
      renderInspector();
    }
  });
  root.addEventListener("input", (event) => {
    if(event.target.id==='ws-repo-depth'){repositorySelection().reviewDepth=event.target.value;updateRepositoryControls();return;}
    if (['ws-repo-title', 'ws-repo-profile'].includes(event.target.id)) {
      repositorySelection()[event.target.id === 'ws-repo-title' ? 'title' : 'profile'] = event.target.value;
      updateRepositoryControls(); return;
    }
    if (event.target.id === "ws-gap-search") {
      gapQuery = event.target.value;
      const pos = event.target.selectionStart;
      root.querySelector("#ws-unresolved").outerHTML = connectionCoverageHtml();
      root.querySelector("#ws-unresolved").open = true;
      const input = root.querySelector("#ws-gap-search");
      input.focus();
      input.setSelectionRange(pos, pos);
    }
    if (event.target.id === "ws-search") {
      query = event.target.value;
      page = 0;
      const pos = event.target.selectionStart;
      renderBody();
      const input = root.querySelector("#ws-search");
      input.focus();
      input.setSelectionRange(pos, pos);
    }
  });
  root.addEventListener("change", (event) => {
    if (event.target.id === 'ws-review-scope') { reviewScope = event.target.value; updateRepositoryControls(); return; }
    if (event.target.hasAttribute('data-primary-repo')) {
      repositorySelection().repositories = [...root.querySelectorAll('[data-primary-repo]:checked')].map(n => n.value).sort();
      updateRepositoryControls(); return;
    }
    if (event.target.id === 'dc-profile') { saveDeployment({ action: 'profile', profile: event.target.value }); return; }

    const id = event.target.id;
    if (id.startsWith("ws-validation-") || id === 'ws-poc-file' || id.startsWith('ws-repo-') || event.target.hasAttribute('data-primary-repo')) return;
    if (id === "ws-gap-search" || id === "ws-search") return;
    if (id === "ws-review-workers") {
      reviewWorkers = Number(event.target.value);
      return;
    }
    if (id === "ws-until-complete") {
      runUntilComplete = event.target.checked;
      root.querySelector("#ws-request-budget").disabled = runUntilComplete;
      return;
    }
    if (id === "ws-token-target") {
      tokenTarget = event.target.value;
      return;
    }
    if (id === "ws-request-budget") {
      requestBudget = Number(event.target.value);
      return;
    }
    if (id === "ws-show-unresolved") showUnresolved = event.target.checked;
    if (id === "ws-show-supporting") showSupporting = event.target.checked;
    if (id === "ws-level") level = event.target.value;
    if (id === "ws-lens") lens = event.target.value;
    if (id === "ws-focus") {
      focus = event.target.value;
      level = "focus";
    }
    if (id === "ws-actor" || id === "ws-matrix-actor")
      actor = event.target.value;
    if (id === "ws-row-kind") window.wsRowKind = event.target.value;
    if (id === "ws-disposition") dispositionFilter = event.target.value;
    if (id === "ws-threat-type") threatType = event.target.value;
    if (id === "ws-access-scope") { accessScope = event.target.value; selected = ''; actor = ''; page = 0; }
    if (id === "ws-access-unresolved") { includeUnresolvedAccess = event.target.checked; selected = ''; actor = ''; page = 0; }
    if (id === "ws-category") categoryFilter = event.target.value;
    if (id.startsWith("ws-")) renderBody();
    if (["ws-matrix-actor", "ws-access-scope", "ws-access-unresolved"].includes(id)) renderInspector();
  });
  root.addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.target,
      fd = new FormData(form);
    if(form.dataset.deploymentQuestion) {
      try { const changed=await api('threats/deployment-answer',{modelRevision:model.modelRevision,questionId:form.dataset.deploymentQuestion,...Object.fromEntries(fd)});update(changed);notify('Deployment declaration saved. Code coverage is unchanged.'); }
      catch(error){notify(error.message,true);}
      return;
    }
    if (form.id === "ws-source-conclusion") {
      await save({ ...Object.fromEntries(fd), action: "source-conclusion", subjectId: selected,
        evidenceIds: fd.getAll("evidenceIds") });
    }
    if (form.id === "ws-decision") {
      const riskFactors = {};
      if (fd.has("useRiskFactors"))
        for (const [key, value] of fd)
          if (key.startsWith("risk.")) {
            const [, group, factor] = key.split(".");
            (riskFactors[group] ||= {})[factor] =
              value === "" ? null : Number(value);
          }
      const decision = Object.fromEntries(
        [...fd].filter(
          ([key]) => !key.startsWith("risk.") && key !== "useRiskFactors",
        ),
      );
      await save({
        action: "decision",
        subjectId: selected,
        ...decision,
        ...(fd.has("useRiskFactors") ? { riskFactors } : {}),
      });
    }
    if (form.id === "ws-record-form") {
      const record = {};
      if (form.dataset.id) record.id = form.dataset.id;
      for (const [key, type] of Object.entries(fields[form.dataset.kind])) {
        const value =
          typeof type === "string" &&
          type.startsWith("@") &&
          ![
            "source",
            "target",
            "parentId",
            "sourceDomainId",
            "targetDomainId",
          ].includes(key)
            ? fd.getAll(key)
            : fd.get(key) || "";
        record[key] = value;
      }
      await save({ action: "upsert", kind: form.dataset.kind, record });
    }
  });
  root.addEventListener("click", (event) => {
    const b = event.target.closest("[data-explore-issue]");
    if (b)
      openExploration?.(b.dataset.exploreIssue).catch((error) =>
        notify(error.message, true),
      );
  });
  window.SynthesisWorkspace = {
    render(value, callbacks) {
      if (!model) reviewScope = value.pocScope ? 'poc' : 'system';
      model = value;
      s = value.systemModel;
      threatIndex = new Map((s?.threats || []).map((t) => [t.id, t]));
      ({
        api,
        download,
        notify,
        update,
        startReview,
        validateThreats,
        stopReview,
        openExploration,
        providerAvailable,
      } = callbacks);
      if (s) render();
    },
    setStatus(value) {
      jobState = value;
      const sectionPanel = root.querySelector('#ws-section-progress');
      if (sectionPanel) {
        const focused = sectionPanel.contains(document.activeElement) ? document.activeElement?.dataset.sectionPdf : null;
        sectionPanel.innerHTML = window.SynthesisSectionProgress?.(value.sectionProgress,value,value.persistence) || '';
        if (focused) [...sectionPanel.querySelectorAll('[data-section-pdf]')].find(b=>b.dataset.sectionPdf===focused)?.focus({preventScroll:true});
      }
      const sectionStart = root.querySelector('#ws-start-sections');
      if (sectionStart) sectionStart.disabled = !value.inference || ['running','cancelling'].includes(value.status) || value.connectionLost;
      for (const sectionStop of root.querySelectorAll('[data-stop-review]')) {
        const forSections = sectionStop.hasAttribute('data-section-stop');
        sectionStop.hidden = !(['running','cancelling'].includes(value.status) && value.mode === 'review' && forSections === (value.reviewScope === 'sections'));
      }
      const progress = root.querySelector("#ws-run-progress");
      if (progress)
        progress.textContent =
          window.SynthesisReviewRun?.(
            value.reviewRuns?.stride || model.aiReview,
          ) || "";
      const meter = root.querySelector("#ws-usage");
      if (meter && value.tokenUsage) {
        const html = usageHtml(value.tokenUsage);
        if (meter.dataset.signature !== JSON.stringify(value.tokenUsage)) {
          const open = [...meter.querySelectorAll("details[open]")].map(
            (d) => d.dataset.usageDetails,
          );
          meter.innerHTML = html;
          meter.querySelectorAll("details").forEach((d) => {
            d.open = open.includes(d.dataset.usageDetails);
          });
          meter.dataset.signature = JSON.stringify(value.tokenUsage);
        }
      }
      const run = root.querySelector("[data-start-review]");
      if (run)
        run.disabled =
          !value.inference || ["running", "cancelling"].includes(value.status) || repositoryScopeBlocked();
      for (const button of root.querySelectorAll('[data-validate-threats]')) button.disabled = !value.inference || ['running','cancelling'].includes(value.status);
      const validationStop = root.querySelector('[data-stop-validation]');
      if (validationStop) validationStop.hidden = !(value.status === 'running' && value.mode === 'threat-validation');
      const workers = root.querySelector("#ws-review-workers");
      if (workers)
        workers.disabled = ["running", "cancelling"].includes(value.status);
      updateRepositoryControls();
    },
    setConnectionError() {
      jobState = {...jobState,connectionLost:true,serverTime:new Date().toISOString()};
      const panel = root.querySelector('#ws-section-progress');
      if (panel) panel.innerHTML = window.SynthesisSectionProgress?.(jobState.sectionProgress,jobState,jobState.persistence) || '';
      const start = root.querySelector('#ws-start-sections');if(start)start.disabled=true;
    },
    showReferences(anchors = []) {
      const interfaceIds = new Set(
        anchors.filter((a) => a.kind === "interface").map((a) => a.id),
      );
      const component = s?.components.find(
        (c) =>
          (c.interfaceIds || []).some((i) => interfaceIds.has(i)) ||
          anchors.some((a) => a.kind === "component" && a.id === c.id),
      );
      view = "system";
      selected = component?.id || "";
      focus = component?.id || "";
      render();
    },
    showMatrix() {
      view = "matrix";
      render();
    },
  };
})();
