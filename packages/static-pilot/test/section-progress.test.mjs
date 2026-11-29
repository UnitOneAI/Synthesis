import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import vm from 'node:vm';
import { sectionContextKey } from '../src/automatic-sections.mjs';
import { sectionProgress } from '../src/section-progress.mjs';

function fixture() {
  const model = { modelRevision: 'revision', sourceGraph: { fingerprint: 'graph' } };
  const startedAt = '2026-11-28T12:00:00.000Z';
  model.automaticSections = {
    plan: { contextKey: sectionContextKey(model), sections: Array.from({length:1461}, (_, i) => ({id:`s${i}`,title:`Section ${i}`,interfaceIds:[`i${i}`]})) },
    results: { s0: {status:'complete',finishedAt:startedAt}, s1: {status:'running'}, s2: {status:'blocked'}, s3: {status:'failed'} },
    run: {status:'running',activeSection:'s1',startedAt,usageStartIndex:1,concurrency:4,lastProgressAt:startedAt},
  };
  model.usageLedger = {attempts:[
    {status:'completed',usage:{totalTokens:999999}},
    {status:'completed',startedAt,endedAt:'2026-11-28T12:01:00.000Z',usage:{totalTokens:1234}},
    {status:'failed',startedAt:'2026-11-28T12:01:00.000Z',endedAt:'2026-11-28T12:01:01.000Z',usage:null},
    {status:'in-flight',startedAt:'2026-11-28T12:02:00.000Z',reviewStage:'challenge',usage:null},
  ]};
  model.featureReviewRun = {scopeId:'s1',phase:'engineering'};
  return model;
}

test('live section status separates section completion from requests and includes only this run usage', () => {
  const model=fixture(), before=JSON.stringify(model), p=sectionProgress(model);
  assert.deepEqual(p.counts,{total:1461,complete:1,blocked:1,failed:1,pending:1457,active:1});
  assert.equal(p.phase,'challenge');assert.equal(p.activeSection.id,'s1');assert.equal(p.activeRequests,1);assert.equal(p.workerLimit,4);
  assert.equal(p.requests,3);assert.equal(p.reportedTokens,1234);assert.equal(p.unknownUsage,1);
  assert.equal(p.lastActivityAt,'2026-11-28T12:02:00.000Z');assert.equal(p.categoriesComplete,null);
  assert.ok(JSON.stringify(p).length<3000,'1461 sections do not become 1461 status rows');assert.equal(JSON.stringify(model),before);
});

test('stale, interrupted and incomplete sections cannot claim a completed run', () => {
  const model=fixture();model.automaticSections.run.status='interrupted';
  assert.equal(sectionProgress(model).state,'paused');assert.equal(sectionProgress(model).activeRequests,0);assert.equal(sectionProgress(model).counts.active,0);
  model.modelRevision='changed';const stale=sectionProgress(model);assert.equal(stale.state,'stale');assert.equal(stale.counts.complete,0);assert.equal(stale.counts.pending,1461);assert.equal(stale.recentReports.length,0);
  const fresh=fixture();fresh.automaticSections.run.status='finished-with-blockers';assert.equal(sectionProgress(fresh).state,'attention');
  fresh.automaticSections.run.status='failed';assert.equal(sectionProgress(fresh).state,'failed');
});

test('completed reports are bounded and sorted by completion time, and older runs use timestamp accounting', () => {
  const model=fixture(),state=model.automaticSections;
  for (const [i,s] of state.plan.sections.entries()) state.results[s.id]={status:'complete',finishedAt:`2026-11-28T12:${String(i%60).padStart(2,'0')}:00.000Z`};
  state.run.status='complete';state.run.activeSection=null;state.run.finishedAt='2026-11-28T12:01:01.000Z';delete state.run.usageStartIndex;
  const p=sectionProgress(model);assert.equal(p.state,'complete');assert.equal(p.recentReports.length,5);assert.equal(p.requests,2);assert.equal(p.reportedTokens,1234);assert.equal(p.activeRequests,0);
  assert.ok(p.recentReports.every(r=>r.finishedAt.endsWith('59:00.000Z')));
});

const context={window:{}};vm.runInNewContext(await fs.readFile(new URL('../public/section-progress.js',import.meta.url),'utf8'),context);
const render=context.window.SynthesisSectionProgress;
test('human progress distinguishes slow activity, disconnection, stopping and unsaved work without false percentages', () => {
  const p=sectionProgress(fixture()),job={status:'running',mode:'review',reviewScope:'sections',serverTime:'2026-11-28T12:05:00.000Z'};
  const html=render(p,job,{lastSavedAt:'2026-11-28T12:01:00.000Z'});
  assert.match(html,/Challenging a candidate conclusion/);assert.match(html,/1 \/ 1,461 sections complete/);assert.match(html,/No new review activity/);assert.match(html,/1 ended requests have unknown token usage/);assert.doesNotMatch(html,/All planned sections complete/);
  assert.match(render(p,{...job,connectionLost:true}),/current run status is unknown/);
  assert.match(render(p,{...job,status:'cancelling'}),/Stopping — preserving/);
  assert.match(render(p,job,{saving:true}),/Saving review progress/);
  assert.match(render(p,job,{error:'Workspace checkpoint failed'}),/Review stopped — attention required/);
  assert.match(render(p,{status:'ready'}),/None active/);
});

test('progress display escapes names and never treats unknown usage as a zero-cost completed request', () => {
  const p=sectionProgress(fixture());p.activeSection.title='<img src=x onerror=alert(1)>';p.recentReports[0].title='<script>alert(1)</script>';
  const html=render(p,{status:'running',reviewScope:'sections'});
  assert.doesNotMatch(html,/<img|<script/);assert.match(html,/&lt;img/);assert.match(html,/reported|Reported tokens/);assert.match(html,/unknown token usage/);
});

test('a restored plan with no active section or feature run still produces status', () => {
  const model=fixture();delete model.featureReviewRun;model.automaticSections.run={status:'interrupted'};model.automaticSections.results={};
  const p=sectionProgress(model);assert.equal(p.state,'paused');assert.equal(p.activeSection,null);assert.equal(p.requests,0);assert.equal(p.counts.pending,1461);
});
