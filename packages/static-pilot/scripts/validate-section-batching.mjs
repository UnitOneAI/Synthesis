#!/usr/bin/env node
import fs from 'node:fs/promises';
import {createReadStream} from 'node:fs';
import path from 'node:path';
import {createHash,randomUUID} from 'node:crypto';
import {parseArgs} from 'node:util';
import {pathToFileURL} from 'node:url';
import {workspaceStore} from '../src/workspace-store.mjs';
import {GraphStore,attachGraph} from '../src/graph-store.mjs';
import {modelConfig} from '../src/model-review.mjs';
import {reviewThreatScenarios} from '../src/threat-validation.mjs';
import {sectionCompletion} from '../src/automatic-sections.mjs';
import {sectionReport} from '../src/section-report.mjs';
import {within} from '../src/sources.mjs';

const hashFile=async file=>{const hash=createHash('sha256');for await(const chunk of createReadStream(file))hash.update(chunk);return hash.digest('hex');};
const settled=c=>['static-supported','ruled-out'].includes(c.assessment)&&(c.assessment!=='static-supported'||c.challengeCompleted===true);
export function compareResults(serial,adaptive,integrity) {
 const a=new Map(serial.cases.map(c=>[c.id,c])),b=new Map(adaptive.cases.map(c=>[c.id,c]));
 const sameCases=a.size===b.size&&[...a.keys()].every(id=>b.has(id));
 const changedOutcomes=[...a].filter(([id,c])=>b.get(id)?.assessment!==c.assessment).map(([id])=>id);
 const completed=sameCases&&serial.cases.length>0&&serial.cases.every(settled)&&adaptive.cases.every(settled);
 const coveragePreserved=JSON.stringify(serial.coverage)===JSON.stringify(adaptive.coverage)&&serial.coverage.length===6&&new Set(serial.coverage.map(c=>c.category)).size===6&&serial.coverage.every(c=>c.complete);
 const comparable=serial.reportedTokens>0&&adaptive.reportedTokens>0&&serial.elapsedSeconds>0&&completed&&coveragePreserved&&integrity.graphUnchanged&&integrity.snapshotUnchanged&&!serial.unknownUsage&&!adaptive.unknownUsage&&!changedOutcomes.length;
 return {scope:'Engineering assessment and challenge of the same selected scenarios. Existing discovery and other assessments retained.',serial,adaptive,integrity,checks:{sameCases,completed,coveragePreserved,changedOutcomes},comparable,
  savings:comparable?{tokensPercent:Math.round((1-adaptive.reportedTokens/serial.reportedTokens)*1000)/10,timePercent:Math.round((1-adaptive.elapsedSeconds/serial.elapsedSeconds)*1000)/10}:null,
  reviewerAction:'Compare each paired conclusion, control evidence and deployment conditions. Equal counts and outcome labels do not prove equivalent detection. No runtime test or full JCI cold scan is claimed.'};
}
export async function safeOutput(output,sourceRoot,workspace) {
 const requested=path.resolve(output);let ancestor=requested;
 while(true){try{await fs.lstat(ancestor);break;}catch(e){if(e.code!=='ENOENT')throw e;const parent=path.dirname(ancestor);if(parent===ancestor)throw e;ancestor=parent;}}
 const real=path.resolve(await fs.realpath(ancestor),path.relative(ancestor,requested));
 if([sourceRoot,workspace].some(root=>within(root,real)))throw Error('Comparison exports must be outside source repositories and the saved workspace');
 await fs.mkdir(real,{recursive:true,mode:0o700});
 const dir=path.join(await fs.realpath(real),'batch-validation-'+new Date().toISOString().replace(/[:.]/g,'-')+'-'+randomUUID().slice(0,8));
 await fs.mkdir(dir,{mode:0o700});return dir;
}
export async function runComparison(options,{fetchImpl=fetch,progress=console.log}={}) {
 const root=await fs.realpath(options.sourceRoot),workspace=await fs.realpath(options.workspace);
 const count=Number(options.cases ?? 4),budget=Number(options.maxRequests ?? 12);
 if(!Number.isInteger(count)||count<1||count>4||!Number.isInteger(budget)||budget<1||budget>20)throw Error('Use 1–4 cases and 1–20 requests per mode');
 // The ordinary workspace lock prevents concurrent server writes. Never save it.
 const store=await workspaceStore(root,workspace);let graph;
 try {
  const initial=await store.load();if(!initial)throw Error('Saved workspace not found');
  graph=new GraphStore(path.join(workspace,'graph.sqlite'),{readOnly:true});attachGraph(initial.model.sourceGraph,graph);
  const eligible=(initial.model.automaticSections?.plan.sections || []).filter(s=>{
   const r=initial.model.automaticSections.results[s.id];return r?.status==='complete'&&r.review?.threats?.length&&sectionCompletion({...initial.model,aiReview:r.review,threatValidation:r.validation},s).complete;
  });
  const list=eligible.map(s=>({id:s.id,title:s.title,operations:s.interfaceIds.length,scenarios:initial.model.automaticSections.results[s.id].review.threats.length}));
  if(!options.run)return {eligibleSections:list,providerCalls:0,instruction:'Run with --run to compare at most four scenarios from one completed section. Stop the Synthesis server first.'};
  const section=options.sectionId?eligible.find(s=>s.id===options.sectionId):eligible[0];
  if(!section)throw Error('No matching completed section with current six-category evidence. Finish one automatic section first, then validate it. No model calls made.');
  const config=modelConfig(options.provider,options.model,{...process.env,SYNTHESIS_STRUCTURED_OUTPUTS:'1'},{...(options.baseUrl?{baseUrl:options.baseUrl}:{}),...(options.apiVersion?{apiVersion:options.apiVersion}:{})});
  const output=await safeOutput(options.output,root,workspace);
  const before={snapshot:await hashFile(path.join(workspace,'snapshot.json')),graph:await hashFile(path.join(workspace,'graph.sqlite'))};
  const selected=initial.model.automaticSections.results[section.id].review.threats.slice(0,count).map(t=>t.id),results=[];
  await fs.writeFile(path.join(output,'scope.json'),JSON.stringify({sectionId:section.id,title:section.title,operations:section.operations,caseIds:selected,maxRequestsPerMode:budget,sourceRevision:initial.model.modelRevision,graphFingerprint:initial.model.sourceGraph.fingerprint,localCache:false},null,2),{mode:0o600});
  for(const mode of ['serial','adaptive']) {
   const {model,manifest}=structuredClone(initial);attachGraph(model.sourceGraph,graph);
   const saved=model.automaticSections.results[section.id];model.aiReview=structuredClone(saved.review);model.threatValidation=structuredClone(saved.validation);
   model.threatValidation.entries=model.threatValidation.entries.filter(e=>!selected.includes(e.sourceId));delete model.threatValidationHistory;
   // Each mode starts with no calibration or response-cache advantage.
   model.usageLedger={version:1,attempts:[]};const started=performance.now();
   progress(`${mode}: ${selected.length} scenarios, at most ${budget} provider requests; graph remains read-only.`);
   await reviewThreatScenarios(manifest,model,{sourceRoot:root,config:{...config,compactEvidence:true,batchThreats:mode==='adaptive'},budget,contextRounds:3,finishCaseFirst:true,threatIds:selected,fetchImpl,progress,
    checkpoint:async()=>fs.writeFile(path.join(output,mode+'-checkpoint.json'),JSON.stringify({review:model.threatValidation,usageLedger:model.usageLedger}),{mode:0o600})});
   const attempts=model.usageLedger.attempts,completion=sectionCompletion(model,section);
   const result={mode,elapsedSeconds:Math.round((performance.now()-started)*10)/10000,calls:attempts.length,reportedTokens:attempts.reduce((n,a)=>n+(a.usage?.totalTokens || 0),0),unknownUsage:attempts.filter(a=>!a.usage).length,
    coverage:completion.categories.map(c=>({category:c.category,complete:c.complete})),sectionComplete:completion.complete,cases:selected.map(id=>{const e=model.threatValidation.entries.find(e=>e.sourceId===id);return {id,assessment:e?.assessment || 'not-assessed',challengeCompleted:e?.challengeCompleted===true,conclusion:e?.engineering?.conclusion,conditions:e?.engineering?.conditions,controls:e?.controls,trace:e?.trace,missingEvidence:e?.missingEvidence,error:e?.error};}),sizing:attempts.filter(a=>a.batchPolicy).map(a=>({attemptId:a.id,...a.batchPolicy}))};
   results.push(result);saved.review=model.aiReview;saved.validation=model.threatValidation;saved.completion=completion;saved.calls=result.calls;saved.reportedTokens=result.reportedTokens;saved.unknownUsageRequests=result.unknownUsage;saved.status=completion.complete?'complete':'blocked';
   let html=await sectionReport(model,manifest,root,section.id);
   html=html.replace('<h2>Scope and boundary assumptions</h2>',`<p><strong>Comparison scope:</strong> ${selected.length} scenarios freshly assessed in ${mode} mode. Other assessments and discovery/category decisions were retained. Execution totals below cover this comparison only. This is not a new whole-section or whole-codebase scan.</p><h2>Scope and boundary assumptions</h2>`);
   await fs.writeFile(path.join(output,mode+'-report.html'),html,{mode:0o600});await fs.writeFile(path.join(output,mode+'-result.json'),JSON.stringify(result,null,2),{mode:0o600});
   if(before.snapshot!==await hashFile(path.join(workspace,'snapshot.json'))||before.graph!==await hashFile(path.join(workspace,'graph.sqlite')))throw Error('Saved inputs changed during validation. Do not compare the runs.');
   if(model.threatValidation.stopReason==='provider-or-source-failure'||model.threatValidation.status==='failed'||result.cases.some(c=>c.assessment==='failed'&&/^Provider |^Unsupported provider/.test(c.error || '')))break;
  }
  if(results.length!==2)return {output,status:'stopped',reason:'Provider or source failure; inspect the saved checkpoint. The second mode was not billed.'};
  const comparison=compareResults(results[0],results[1],{graphUnchanged:before.graph===await hashFile(path.join(workspace,'graph.sqlite')),snapshotUnchanged:before.snapshot===await hashFile(path.join(workspace,'snapshot.json'))});
  await fs.writeFile(path.join(output,'comparison.json'),JSON.stringify(comparison,null,2),{mode:0o600});
  const rows=results.map(r=>`| ${r.mode} | ${r.calls} | ${r.reportedTokens} | ${r.elapsedSeconds}s | ${r.cases.filter(settled).length}/${selected.length} | ${r.unknownUsage} |`).join('\n');
  await fs.writeFile(path.join(output,'READ-ME.md'),`# JCI batch validation\n\n${comparison.scope}\n\n| Mode | Requests | Reported tokens | Time | Settled cases | Unknown usage |\n| --- | ---: | ---: | ---: | ---: | ---: |\n${rows}\n\nStructural comparison eligible: ${comparison.comparable}. ${comparison.savings?`Measured token reduction: ${comparison.savings.tokensPercent}%; time reduction: ${comparison.savings.timePercent}%. Negative values mean a regression.`:'Savings are withheld because completion, coverage, outcomes, integrity or usage checks did not pass.'}\n\n${comparison.reviewerAction}\n\nOpen serial-report.html and adaptive-report.html; Print / Save as PDF. comparison.json contains paired conclusions, conditions, citations and every adaptive sizing decision. Keep this confidential. The original workspace was not saved or replaced.\n`,{mode:0o600});
  return {output,status:comparison.comparable?'ready-for-review':'requires-review',checks:comparison.checks,savings:comparison.savings};
 } finally {graph?.close();await store.close();}
}
async function main() {
 const {values:v}=parseArgs({options:{workspace:{type:'string'},'source-root':{type:'string'},output:{type:'string'},'section-id':{type:'string'},cases:{type:'string'},'max-requests':{type:'string'},provider:{type:'string'},model:{type:'string'},'base-url':{type:'string'},'api-version':{type:'string'},run:{type:'boolean'},help:{type:'boolean'}}});
 if(v.help){console.log('Stop Synthesis. Set the gateway key in this PowerShell window.\nnode scripts/validate-section-batching.mjs --workspace <saved workspace> --source-root <clones> [--run --output <exports> --provider <provider> --model <model> --base-url <gateway> --api-version <date>]\nWithout --run, list eligible completed sections without model calls. Default: first completed section, up to four scenarios, twelve requests per mode. Optional: --section-id ID --cases 1..4 --max-requests 1..20.');return;}
 if(!v.workspace||!v['source-root']||v.run&&(!v.output||!v.provider||!v.model))throw Error('Supply --workspace and --source-root; --run also requires --output, --provider and --model');
 const result=await runComparison({workspace:v.workspace,sourceRoot:v['source-root'],output:v.output,sectionId:v['section-id'],cases:v.cases,maxRequests:v['max-requests'],provider:v.provider,model:v.model,baseUrl:v['base-url'],apiVersion:v['api-version'],run:v.run});console.log(JSON.stringify(result,null,2));if(v.run&&result.status!=='ready-for-review')process.exitCode=2;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href)main().catch(error=>{console.error(error.message);process.exitCode=1;});
