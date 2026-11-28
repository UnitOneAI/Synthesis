import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import {compareResults,safeOutput,runComparison} from '../scripts/validate-section-batching.mjs';
import {reportFixture} from './report-fixture.mjs';
import {workspaceStore} from '../src/workspace-store.mjs';
import {GraphStore} from '../src/graph-store.mjs';
const result=()=>({calls:2,elapsedSeconds:10,reportedTokens:100,unknownUsage:0,coverage:['S','T','R','I','D','E'].map(category=>({category,complete:true})),cases:[{id:'one',assessment:'static-supported',challengeCompleted:true}]});
const integrity={snapshotUnchanged:true,graphUnchanged:true};
test('qualification refuses savings for missing challenges, unknown usage, changed outcomes or missing STRIDE categories',()=>{
 const a=result(),b={...result(),reportedTokens:80,elapsedSeconds:8};assert.deepEqual(compareResults(a,b,integrity).savings,{tokensPercent:20,timePercent:20});
 for(const change of [r=>r.cases[0].challengeCompleted=false,r=>r.cases=[],r=>r.cases[0].assessment='ruled-out',r=>r.unknownUsage=1,r=>r.coverage.pop(),r=>r.coverage[0].complete=false]){const c=structuredClone(b);change(c);assert.equal(compareResults(a,c,integrity).savings,null);}
 assert.equal(compareResults(a,b,{...integrity,graphUnchanged:false}).savings,null);
 assert.equal(compareResults(a,b,{...integrity,snapshotUnchanged:false}).savings,null);
 const worse={...b,reportedTokens:120,elapsedSeconds:12};assert.deepEqual(compareResults(a,worse,integrity).savings,{tokensPercent:-20,timePercent:-20});
});
test('qualification output cannot be written into sources or the saved workspace, including a directory link',async t=>{
 const f=await reportFixture();t.after(()=>fs.rm(f.dir,{recursive:true,force:true}));await fs.mkdir(f.workspace);
 await assert.rejects(safeOutput(path.join(f.root,'exports'),f.root,f.workspace),/outside/);await assert.rejects(safeOutput(path.join(f.workspace,'exports'),f.root,f.workspace),/outside/);
 const link=path.join(f.dir,'linked-sources');await fs.symlink(f.root,link,process.platform==='win32'?'junction':'dir');await assert.rejects(safeOutput(path.join(link,'exports'),f.root,f.workspace),/outside/);
 const output=await safeOutput(path.join(f.dir,'exports'),f.root,f.workspace);assert.ok((await fs.stat(output)).isDirectory());
});
test('listing qualification scope makes no provider calls, preserves the snapshot and rejects an unfinished section',async t=>{
 const f=await reportFixture();t.after(()=>fs.rm(f.dir,{recursive:true,force:true}));const store=await workspaceStore(f.root,f.workspace);await store.save({model:f.model,manifest:f.manifest});await store.close();
 const graph=new GraphStore(path.join(f.workspace,'graph.sqlite'));graph.close();const before=await fs.readFile(path.join(f.workspace,'snapshot.json'),'utf8');let calls=0;
 const options={workspace:f.workspace,sourceRoot:f.root,output:path.join(f.dir,'exports'),provider:'anthropic',model:'fixture'},deps={fetchImpl:()=>{calls++;throw Error('No call allowed');},progress:()=>{}};
 const list=await runComparison(options,deps);assert.deepEqual(list.eligibleSections,[]);assert.equal(list.providerCalls,0);
 await assert.rejects(runComparison({...options,run:true},deps),/Finish one automatic section/);assert.equal(calls,0);assert.equal(await fs.readFile(path.join(f.workspace,'snapshot.json'),'utf8'),before);
 await assert.rejects(fs.stat(path.join(f.workspace,'writer.lock')),e=>e.code==='ENOENT');
});

test('bounded comparison exports paired reviews and six-category coverage without saving the original workspace',async t=>{
 const f=await reportFixture();t.after(()=>fs.rm(f.dir,{recursive:true,force:true}));
 const {reviewAutomaticSections}=await import('../src/automatic-section-run.mjs'),{verifiedStrideSource,prepareStrideEvidence}=await import('../src/stride-evidence.mjs'),{REPOSITORY_CATEGORIES}=await import('../src/repository-assessment-summary.mjs');
 const {threatIssue,threatValidationKey}=await import('../src/threat-validation-state.mjs'),{sha}=await import('../src/sources.mjs'),{expandEvidence}=await import('../src/evidence-transport.mjs');
 const source=await verifiedStrideSource(f.model,f.manifest,f.root);
 await reviewAutomaticSections(f.model,f.manifest,{provider:'anthropic',model:'fixture',apiKey:'fixture'},new Map(),async(_,req)=>{const p=expandEvidence(JSON.parse(JSON.parse(req.body).messages[0].content));return Response.json({stop_reason:'end_turn',usage:{input_tokens:10,output_tokens:20},content:[{type:'text',text:JSON.stringify({summary:'Synthetic category fixture',threats:[],connections:[],questions:[],explorationRequests:[],categoryReviews:REPOSITORY_CATEGORIES.map(category=>({category,status:'no-scenario-identified',interfaceIds:p.reviewUnit.primaryInterfaceIds,rationale:'Fixture only',citations:p.sourceContext.records.map(r=>({recordId:r.id,line:r.startLine,endLine:r.endLine,role:'context'})),threatIndexes:[],missingEvidence:[],deploymentConditions:[],remediation:''}))})}]});},{sourceRoot:f.root,verifiedSource:source,prepareBatch:b=>prepareStrideEvidence(b.packet,source),concurrency:1});
 const section=f.model.automaticSections.plan.sections[0],saved=f.model.automaticSections.results[section.id],i=f.model.interfaces.find(i=>section.interfaceIds.includes(i.id));
 const threat={id:'fixture-threat',title:'Synthetic conditional path',scenario:'Fixture only',interfaceIds:[i.id],evidenceIds:i.evidence,category:'Tampering'};saved.review.threats=[threat];
 const view={...f.model,aiReview:saved.review};saved.validation={contextKey:threatValidationKey(view),entries:[{sourceId:threat.id,issueHash:sha(JSON.stringify(threatIssue(view,threat))),assessment:'static-supported',challengeCompleted:true,draftAssessment:{assessment:'static-supported'},engineering:{version:2,consistency:{status:'consistent'},obligations:['entry','sensitive-operation','path-binding','applicable-controls'].map(kind=>({kind,status:'established',citations:[{recordId:'fixture'}]}))}}]};
 const store=await workspaceStore(f.root,f.workspace);await store.save({model:f.model,manifest:f.manifest});await store.close();const graph=new GraphStore(path.join(f.workspace,'graph.sqlite'));graph.close();
 const before=await fs.readFile(path.join(f.workspace,'snapshot.json'),'utf8');const oldKey=process.env.ANTHROPIC_API_KEY;process.env.ANTHROPIC_API_KEY='fixture';t.after(()=>{if(oldKey===undefined)delete process.env.ANTHROPIC_API_KEY;else process.env.ANTHROPIC_API_KEY=oldKey;});let calls=0;
 const result=await runComparison({workspace:f.workspace,sourceRoot:f.root,output:path.join(f.dir,'exports'),provider:'anthropic',model:'fixture',run:true,cases:1,maxRequests:4},{progress:()=>{},fetchImpl:async(_,req)=>{
  calls++;const p=expandEvidence(JSON.parse(JSON.parse(req.body).messages[0].content));const assess=records=>{const r=records[0],ref={recordId:r.id,startLine:r.startLine,endLine:r.startLine,reason:'Synthetic fixture citation'};return {assessment:'static-supported',caseDetails:{actorKind:'external-attacker',actor:'Fixture caller',initialAccess:'Fixture assumption',input:'Fixture input',impact:'Fixture impact',severityChangeConditions:'Deployment'},evidenceReview:{trace:[{...ref,role:'input'},{...ref,role:'sink'}],controls:[ref],counterEvidence:'Synthetic controls checked.',followUp:[]},remediation:{codeFix:'Fixture fix',interimControl:'Fixture restriction',residualRisk:'Deployment',recovery:'Fixture recovery',owner:'unknown',approval:'required',validation:'Test',rollback:'Restore'},engineering:{conditions:[],consistency:{status:'consistent',reason:'Fixture only'},conclusion:'Synthetic fixture assessment, not a real security conclusion.',obligations:['entry','sensitive-operation','path-binding','applicable-controls'].map(kind=>({kind,status:'established',reason:'Fixture only',citations:[ref]})),reviewerQuestions:[]}};};
  const value=p.cases?{sharedControls:[],cases:p.cases.map(c=>({caseId:c.caseId,assessmentJson:JSON.stringify(assess(c.entryRecordIds.map(id=>p.records.find(r=>r.id===id)))),controlApplications:[]}))}:assess(p.records);
  return Response.json({stop_reason:'end_turn',usage:{input_tokens:100,output_tokens:200},content:[{type:'text',text:JSON.stringify(value)}]});
 }});
 assert.equal(calls,4);assert.equal(result.status,'ready-for-review');assert.ok(result.checks.coveragePreserved);assert.equal(await fs.readFile(path.join(f.workspace,'snapshot.json'),'utf8'),before);
 for(const name of ['serial-report.html','adaptive-report.html','comparison.json','READ-ME.md'])assert.ok((await fs.stat(path.join(result.output,name))).size>0);
 const comparison=JSON.parse(await fs.readFile(path.join(result.output,'comparison.json')));assert.equal(comparison.adaptive.sizing.length,2);assert.ok(comparison.integrity.graphUnchanged);assert.ok(comparison.serial.cases[0].challengeCompleted&&comparison.adaptive.cases[0].challengeCompleted);
 let failures=0;const stopped=await runComparison({workspace:f.workspace,sourceRoot:f.root,output:path.join(f.dir,'exports'),provider:'anthropic',model:'fixture',run:true,cases:1,maxRequests:4},{progress:()=>{},fetchImpl:async()=>{failures++;return Response.json({error:'denied'},{status:403});}});assert.equal(stopped.status,'stopped');assert.equal(failures,1,'A gateway failure must not launch and bill the second mode');
});
