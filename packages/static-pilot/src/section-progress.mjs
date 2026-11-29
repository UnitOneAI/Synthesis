import { sectionContextKey } from './automatic-sections.mjs';

// A bounded status projection, not another review plan or a scan of the graph.
// Request counts never serve as a percentage of section completion.
export function sectionProgress(model) {
  const state = model?.automaticSections;
  if (!state) return null;
  const run = state.run || {}, sections = state.plan.sections;
  const stale = state.plan.contextKey !== sectionContextKey(model);
  const counts = { total: sections.length, complete: 0, blocked: 0, failed: 0, pending: 0, active: 0 };
  const recent = [];
  for (const section of sections) {
    const result = state.results[section.id];
    const status = stale ? 'pending' : result?.status;
    if (status === 'complete') {
      counts.complete++;
      recent.push({ id: section.id, title: section.title, finishedAt: result.finishedAt || null });
      recent.sort((a, b) => (b.finishedAt || '').localeCompare(a.finishedAt || ''));
      if (recent.length > 5) recent.pop();
    } else if (status === 'blocked') counts.blocked++;
    else if (status === 'failed') counts.failed++;
    else if (status === 'running' && run.status === 'running') counts.active++;
    else counts.pending++;
  }
  const ledger = model.usageLedger?.attempts || [];
  const attempts = Number.isSafeInteger(run.usageStartIndex)
    ? ledger.slice(run.usageStartIndex)
    : ledger.filter(a => run.startedAt && a.startedAt >= run.startedAt && (!run.finishedAt || a.startedAt <= run.finishedAt));
  const inflight = run.status === 'running' ? attempts.filter(a => a.status === 'in-flight') : [];
  const latest = attempts.at(-1);
  const active = sections.find(s => s.id === run.activeSection);
  const result = state.results[run.activeSection];
  const rawPhase = active && model.featureReviewRun?.scopeId === active.id ? model.featureReviewRun.phase : result?.phase;
  const stage = inflight.at(-1)?.reviewStage;
  const phase = stage === 'challenge' ? 'challenge' : stage === 'assessment' ? 'assessment'
    : rawPhase === 'category evidence' ? 'follow-up' : rawPhase === 'engineering' ? 'assessment'
      : rawPhase === 'discovery' ? 'discovery' : 'planning';
  const terminal = counts.total > 0 && counts.complete === counts.total ? 'complete'
    : run.status === 'running' ? 'running'
      : run.status === 'failed' ? 'failed'
        : run.status === 'interrupted' || run.status === 'cancelled' ? 'paused'
          : counts.blocked || counts.failed ? 'attention' : 'paused';
  return {
    state: stale ? 'stale' : terminal, startedAt: run.startedAt || null, finishedAt: run.finishedAt || null,
    counts, phase, activeSection: active ? { id: active.id, title: active.title, operations: active.interfaceIds.length } : null,
    categoriesComplete: !stale && result?.status === 'complete' ? result.completion?.categories?.filter(c => c.complete).length ?? null : null,
    activeRequests: inflight.length, workerLimit: run.concurrency || null,
    oldestRequestAt: inflight[0]?.startedAt || null,
    lastActivityAt: [run.lastProgressAt, latest?.endedAt, latest?.startedAt, run.startedAt].filter(Boolean).sort().at(-1) || null,
    requests: attempts.length, reportedTokens: attempts.reduce((n, a) => n + (a.usage?.totalTokens || 0), 0),
    unknownUsage: attempts.filter(a => a.status !== 'in-flight' && a.usage?.totalTokens == null).length,
    recentReports: recent, stopReason: run.stopReason || result?.stopReason || (run.status === 'failed' ? 'review-failed' : null),
  };
}
