import {test,expect} from '@playwright/test';
import fs from 'node:fs/promises';
import {reportFixture} from '../report-fixture.mjs';
import {workspaceStore} from '../../src/workspace-store.mjs';
import {serve} from '../../src/server.mjs';
import {automaticSectionPlan} from '../../src/automatic-sections.mjs';
import {modelConfig} from '../../src/model-review.mjs';

test('section progress stays visible through start, challenge, connection loss, saved reports and cancellation',async({page})=>{
  const f=await reportFixture();let app;
  const errors=[];page.on('pageerror',e=>errors.push(e.message));
  try {
    f.model.automaticSections={plan:automaticSectionPlan(f.model),results:{},run:{status:'interrupted'}};
    const store=await workspaceStore(f.root,f.workspace);await store.save({model:f.model,manifest:f.manifest});await store.close();
    app=await serve({sourceRoot:f.root,workspace:f.workspace,persist:true,port:0,quiet:true,modelConfig:modelConfig('anthropic','claude-opus-4-6',{ANTHROPIC_API_KEY:'synthetic'})});
    let override=null,offline=false;
    await page.route('**/api/status',async route=>{
      if(offline==='timeout')return;
      if(offline)return route.abort();
      const response=await route.fetch(),original=await response.json();
      await route.fulfill({response,json:{...original,...override,serverTime:new Date().toISOString()}});
    });
    await page.route('**/api/review',async route=>{
      expect(route.request().postDataJSON().reviewScope).toBe('sections');
      override={status:'running',mode:'review',reviewScope:'sections',message:'Starting sections',sectionProgress:{state:'planning',counts:null,phase:'planning'}};
      await route.fulfill({json:{status:'running'}});
    });
    await page.goto(app.url);await page.getByRole('button',{name:'Open saved graph',exact:true}).click();await page.getByRole('button',{name:'4 · STRIDE matrix',exact:true}).click();
    const card=page.locator('#ws-section-progress'),start=page.locator('#ws-start-sections'),stop=page.locator('[data-section-stop]');
    await start.click();await expect(card).toContainText('Running — preparing section work');await expect(start).toBeDisabled();await expect(stop).toBeVisible();
    override.sectionProgress={state:'running',counts:{total:1461,complete:0,active:1,pending:1460,blocked:0,failed:0},phase:'challenge',activeSection:{id:'one',title:'API gateway · settings · read',operations:1},requests:3,reportedTokens:1234,activeRequests:1,workerLimit:4,lastActivityAt:new Date().toISOString(),oldestRequestAt:new Date().toISOString(),recentReports:[]};
    await expect(card).toContainText('Challenging a candidate conclusion');await expect(card).toContainText('API gateway · settings · read');await expect(card.locator('progress')).toHaveAttribute('value','0');
    await expect(card).toContainText('1,234');await expect(card.getByText('Active model requests / worker limit')).toBeVisible();
    offline=true;await expect(card).toContainText('Status unavailable — current run status is unknown');await expect(start).toBeDisabled();
    offline=false;await expect(card).toContainText('Running — Challenging');
    offline='timeout';await expect(card).toContainText('Status unavailable — current run status is unknown',{timeout:15000});
    // Another poll can enter the simulated outage before the test observes the
    // first timeout. Allow that already-started request's 10s deadline plus a poll.
    offline=false;await expect(card).toContainText('Running — Challenging',{timeout:15000});
    override.sectionProgress.counts={total:1461,complete:1,active:1,pending:1459,blocked:0,failed:0};
    override.sectionProgress.recentReports=[{id:'done',title:'Completed gateway section'}];
    override.persistence={enabled:true,lastSavedAt:new Date().toISOString()};
    await expect(card).toContainText('1 / 1,461 sections complete');await expect(card.getByRole('button',{name:'Completed gateway section · PDF'})).toBeVisible();
    await page.setViewportSize({width:900,height:900});await card.scrollIntoViewIfNeeded();
    const bounds=await card.boundingBox();expect(bounds.x+bounds.width).toBeLessThanOrEqual(900);
    await card.screenshot({path:'test-results/section-progress-running.png'});
    await page.route('**/api/cancel',async route=>{override.status='cancelling';await route.fulfill({json:{status:'cancelling'}});});
    await stop.click();await expect(card).toContainText('Stopping — preserving');await expect(stop).toBeVisible();
    override.status='ready';override.sectionProgress.state='paused';override.sectionProgress.activeSection=null;override.sectionProgress.activeRequests=0;override.sectionProgress.counts.active=0;override.sectionProgress.counts.pending++;
    await expect(card).toContainText('Review paused — saved work is retained');await expect(stop).toBeHidden();await expect(start).toBeEnabled();
    await expect(card).not.toContainText('All planned sections complete');expect(errors).toEqual([]);
  } finally {await page.goto('about:blank').catch(()=>{});await app?.close();await fs.rm(f.dir,{recursive:true,force:true});}
});
