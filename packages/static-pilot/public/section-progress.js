(() => {
  const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const number = n => Number.isFinite(n) ? n.toLocaleString() : '—';
  const ago = (at, now) => {
    if (!at || !Number.isFinite(Date.parse(at))) return 'Not recorded';
    const seconds = Math.max(0, Math.floor((now - Date.parse(at)) / 1000));
    return seconds < 60 ? `${seconds}s ago` : `${Math.floor(seconds / 60)}m ${seconds % 60}s ago`;
  };
  const phases = { planning: 'Planning the next section', discovery: 'Reviewing all six STRIDE categories', 'follow-up': 'Following missing code and controls', assessment: 'Assessing candidate threats', challenge: 'Challenging a candidate conclusion', saving: 'Saving review progress' };
  window.SynthesisSectionProgress = (progress, job = {}, persistence = {}) => {
    const now = Date.parse(job.serverTime || '') || Date.now();
    const running = ['running', 'cancelling'].includes(job.status) && job.reviewScope === 'sections';
    const state = job.connectionLost ? 'disconnected' : persistence.error ? 'failed'
      : job.status === 'cancelling' && running ? 'stopping' : running ? (progress?.counts ? 'running' : 'planning')
        : progress?.state === 'running' ? 'paused' : progress?.state || 'idle';
    const phase = persistence.saving && running ? 'saving' : progress?.phase || 'planning';
    const titles = { idle: 'Ready to start', starting: 'Starting review — waiting for the server', planning: 'Running — preparing section work', running: `Running — ${phases[phase] || 'reviewing evidence'}`, stopping: 'Stopping — preserving completed work', complete: 'All planned sections complete', paused: 'Review paused — saved work is retained', failed: 'Review stopped — attention required', attention: 'Run finished with unresolved sections', stale: 'Saved review needs revalidation', disconnected: 'Status unavailable — current run status is unknown' };
    const c = progress?.counts, active = running ? progress?.activeSection : null;
    const metric = (value, label) => `<div class="ws-progress-metric"><strong>${esc(value)}</strong><span>${esc(label)}</span></div>`;
    const recent = progress?.recentReports || [];
    const activityAge = progress?.lastActivityAt ? (now - Date.parse(progress.lastActivityAt)) / 1000 : 0;
    return `<div class="ws-progress-card" data-state="${esc(state)}" aria-label="Automatic section progress">
      <div class="ws-progress-heading"><span class="ws-progress-dot" aria-hidden="true"></span><h4>${esc(titles[state] || 'Saved section progress')}</h4></div>
      ${state === 'disconnected' ? '<p>Keep the server running. Reconnect to check progress before starting another review.</p>' : ''}
      ${persistence.error ? `<p class="ws-progress-error">${esc(persistence.error)}. Export errors for the failure details.</p>` : ''}
      <p class="ws-progress-current"><strong>Current section:</strong> ${esc(active?.title || (running ? 'Preparing the saved scope…' : 'None active'))}${active ? ` · ${active.operations} ${active.operations === 1 ? 'operation' : 'operations'}` : ''}</p>
      ${c ? `<div class="ws-progress-total"><strong>${number(c.complete)} / ${number(c.total)} sections complete</strong><span>${number(c.pending)} pending · ${number(c.active)} active · ${number(c.blocked)} blocked · ${number(c.failed)} failed</span></div><progress aria-label="Completed sections" value="${c.complete}" max="${Math.max(1, c.total)}"></progress>` : '<p>Section totals appear after planning. No completed sections are implied by this stage.</p>'}
      <div class="ws-progress-metrics">${metric(number(progress?.requests), 'Model requests this run')}${metric(number(progress?.reportedTokens), 'Reported tokens this run')}${metric(`${number(running ? progress?.activeRequests : 0)} / ${number(progress?.workerLimit)}`, 'Active model requests / worker limit')}${metric(progress?.categoriesComplete == null ? (running ? 'Under review' : '—') : `${progress.categoriesComplete} / 6`, 'Current section STRIDE decisions')}</div>
      <ol class="ws-progress-phases" aria-label="Review stages">${Object.entries(phases).map(([key, label]) => `<li${running && key === phase ? ' aria-current="step" class="current"' : ''}>${esc(label)}</li>`).join('')}</ol>
      <p class="hint">Stages may repeat as controls are followed and conclusions are challenged. Request counts are not section completion percentages.</p>
      <div class="ws-progress-freshness"><span>Last review activity: ${esc(ago(progress?.lastActivityAt || job.lastProgressAt, now))}</span><span>Last saved checkpoint: ${esc(ago(persistence.lastSavedAt, now))}</span><span>${job.connectionLost ? 'Connection unavailable' : 'Server status received'}</span></div>
      ${running && progress?.activeRequests ? `<p>Model request active · oldest request started ${esc(ago(progress.oldestRequestAt, now))}. Tokens appear when usage is returned.</p>` : ''}
      ${running && activityAge > 120 ? '<p class="ws-progress-watch">No new review activity for over two minutes. This can be a slow model or local processing; it does not establish a failed run. Check the status and errors before restarting.</p>' : ''}
      ${progress?.stopReason && !running ? `<p><strong>Stop reason:</strong> ${esc(progress.stopReason)}. Use Export errors for details.</p>` : ''}
      ${progress?.unknownUsage ? `<p>${progress.unknownUsage} ended requests have unknown token usage.</p>` : ''}
      ${recent.length ? `<div class="ws-progress-reports"><strong>Completed reports available now</strong>${recent.map(r => `<button data-section-pdf="${esc(r.id)}">${esc(r.title)} · PDF</button>`).join('')}</div>` : ''}
      ${c ? '<p class="hint">Completion covers planned static reviews, not runtime verification. An unresolved section is never counted as complete.</p>' : ''}
    </div>`;
  };
})();
