import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs/promises';
import {threatBatch,validateThreatBatch,THREAT_BATCH_PROMPT} from '../src/threat-batch.mjs';
import {reviewSectionThreats} from '../src/section-batch-review.mjs';
import {validateThreatAssessment,THREAT_ASSESSMENT_SCHEMA,THREAT_ASSESSMENT_PROMPT,THREAT_CHALLENGE_PROMPT} from '../src/threat-validation.mjs';
import {reportFixture} from './report-fixture.mjs';
import {expandEvidence} from '../src/evidence-transport.mjs';
import {batchPolicy,calibrationKey} from '../src/evidence-batch-policy.mjs';
const rec=(id,path)=>({id,repository:'service',path,blobSha256:'hash-'+path,startLine:1,endLine:2,lines:[{line:1,text:'def entry(): return control()'},{line:2,text:'def control(): return write()'}]});
const packet=n=>({candidate:{id:'case'+n,locations:[{repository:'service',path:'route'+n+'.py',line:1,blobSha256:'hash-route'+n+'.py'}]},context:{profile:'fixture'},sectionReview:true,records:[rec('entry'+n,'route'+n+'.py'),rec('control','control.py')],gaps:[],availableFiles:[]});
function assessment(records,status='static-supported'){
 const r=records[0],control=records.find(r=>r.path==='control.py'),ref={recordId:r.id,startLine:1,endLine:1,reason:'Fixture entry'},cr={recordId:control.id,startLine:1,endLine:2,reason:'Fixture control'};
 return {assessment:status,caseDetails:{actorKind:'external-attacker',actor:'Caller',initialAccess:'Assumed access',input:'Fixture input',impact:'Fixture persistent write',severityChangeConditions:'Actual exposure'},evidenceReview:{trace:[{...ref,role:'input'},{...ref,role:'sink'}],controls:[cr],counterEvidence:'Fixture controls examined.',followUp:[]},remediation:{codeFix:'Require authorization',interimControl:'Limit exposure',residualRisk:'Deployment unknown',recovery:'Review writes',owner:'unknown',approval:'required',validation:'Test policy',rollback:'Restore config'},engineering:{conditions:[],consistency:{status:'consistent',reason:'Fixture conclusion agrees with controls'},conclusion:'Fixture caller can perform the operation.',obligations:['entry','sensitive-operation','path-binding','applicable-controls'].map(kind=>({kind,status:status==='ruled-out'&&kind==='applicable-controls'?'blocks-attack':'established',reason:'Cited fixture behavior',citations:[kind==='applicable-controls'?cr:ref]})),reviewerQuestions:[]}};
}
function edit(row,fn){const v=JSON.parse(row.assessmentJson);fn(v);row.assessmentJson=JSON.stringify(v);}
function answer(wire){const control=wire.records.find(r=>r.path==='control.py');return {sharedControls:[{id:'shared',conclusion:'Shared control behavior from the cited implementation.',citations:[{recordId:control.id,startLine:1,endLine:2}]}],cases:wire.cases.map(c=>{const records=c.recordIds.map(id=>wire.records.find(r=>r.id===id));return {caseId:c.caseId,assessmentJson:JSON.stringify(assessment(records)),controlApplications:[{controlId:'shared',effect:'ineffective',reason:'This case reaches the cited control.',bindingCitations:[{recordId:records[0].id,startLine:1,endLine:1}]}]};})};}
const response=v=>Response.json({stop_reason:'end_turn',usage:{input_tokens:100,output_tokens:20},content:[{type:'text',text:JSON.stringify(v)}]});
function referenceAnswer(wire){const v=answer(wire);for(const c of v.cases){for(const a of c.controlApplications){delete a.bindingCitations;a.bindingObligations=['entry','path-binding','applicable-controls'];}edit(c,a=>{const control=a.engineering.obligations.find(o=>o.kind==='applicable-controls');control.citations=[{...a.engineering.obligations[0].citations[0],reason:'Route registration evidence; shared implementation referenced separately'}];});}return v;}
test('explicit control references expand to the same validated evidence without duplicate model citation lists',()=>{
 const batch=threatBatch([1,2].map(n=>({caseId:'case'+n,packet:packet(n)}))),v=referenceAnswer(batch.packet);
 const checked=validateThreatBatch(v,batch,validateThreatAssessment);assert.ok(checked.results.every(r=>r.review?.assessment==='static-supported'));
 for(const r of checked.results){const o=r.review.engineering.obligations.find(o=>o.kind==='applicable-controls');assert.equal(o.citations.length,2);assert.ok(o.citations.some(c=>c.path==='control.py'));assert.deepEqual(r.review.sharedControlApplications[0].bindingObligations,['entry','path-binding','applicable-controls']);}
 // The resolver does not repair missing original evidence, wrong routes, source
 // ranges or ambiguous references. The same local validator remains authoritative.
 const mutations=[
  x=>{x.cases[0].controlApplications[0].bindingObligations=['entry'];},
  x=>{x.cases[0].controlApplications[0].bindingCitations=[];},
  x=>{x.cases[0].controlApplications[0].controlId='invented';},
  x=>{x.sharedControls[0].citations[0].endLine=200;},
  x=>edit(x.cases[0],a=>a.engineering.obligations.find(o=>o.kind==='entry').citations=[]),
  x=>edit(x.cases[0],a=>{for(const o of a.engineering.obligations.filter(o=>['entry','path-binding'].includes(o.kind)))o.citations[0].recordId=batch.packet.cases[1].entryRecordIds[0];})
 ];
 for(const mutate of mutations){const bad=structuredClone(v);mutate(bad);assert.match(validateThreatBatch(bad,batch,validateThreatAssessment).results[0].error,/validation/);}
 const missing=structuredClone(v);edit(missing.cases[0],a=>{a.assessment='needs-context';a.engineering.obligations.find(o=>o.kind==='applicable-controls').status='missing';});missing.cases[0].controlApplications[0].effect='unresolved';missing.cases[0].controlApplications[0].bindingObligations=['applicable-controls'];
 assert.equal(validateThreatBatch(missing,batch,validateThreatAssessment).results[0].review.assessment,'needs-context');
 edit(missing.cases[0],a=>a.engineering.obligations.find(o=>o.kind==='applicable-controls').citations=[]);assert.equal(validateThreatBatch(missing,batch,validateThreatAssessment).results[0].review.assessment,'needs-context');
 const absent=structuredClone(v);absent.cases[0].controlApplications[0].effect='not-applicable';absent.cases[0].controlApplications[0].bindingObligations=['applicable-controls'];assert.ok(validateThreatBatch(absent,batch,validateThreatAssessment).results[0].review);
 edit(absent.cases[0],a=>a.engineering.obligations.find(o=>o.kind==='applicable-controls').citations=[]);assert.match(validateThreatBatch(absent,batch,validateThreatAssessment).results[0].error,/original cited evidence/);
});
test('reference-based batches retain every assessment and independent challenge, and record per-case failures',async t=>{
 const f=await fixture(t);let calls=0;await reviewSectionThreats(f.manifest,f.model,{...f.options,fetchImpl:async(_,req)=>{calls++;const wire=expandEvidence(JSON.parse(JSON.parse(req.body).messages[0].content));const v=referenceAnswer(wire);if(calls===1)v.cases[0].controlApplications[0].bindingObligations=['invented'];return response(v);}});
 assert.ok(f.model.threatValidation.entries.every(e=>e.assessment==='static-supported'&&e.challengeCompleted));assert.equal(f.model.threatValidation.pending,0);
 const failures=f.model.threatValidation.events.filter(e=>e.type==='case-validation-failed');assert.equal(failures.length,1);assert.match(failures[0].failure,/explicit case obligation/);assert.ok(failures[0].attemptId);assert.equal(f.model.usageLedger.attempts.length,calls);
});
test('expanded controls remove only contained verified ranges and retain the original citation audit',()=>{
 const p=packet(1);p.records[1]={...p.records[1],endLine:20,lines:Array.from({length:20},(_,i)=>({line:i+1,text:'control line '+(i+1)}))};
 const batch=threatBatch([{caseId:'case1',packet:p}]),v=referenceAnswer(batch.packet),id=batch.packet.records.find(r=>r.path==='control.py').id;
 edit(v.cases[0],a=>a.engineering.obligations.find(o=>o.kind==='applicable-controls').citations=[{recordId:id,startLine:1,endLine:15}]);
 v.sharedControls[0].citations=Array.from({length:8},(_,i)=>({recordId:id,startLine:i+2,endLine:i+2}));
 const r=validateThreatBatch(v,batch,validateThreatAssessment).results[0];assert.equal(r.review.assessment,'static-supported');
 assert.equal(r.review.engineering.obligations.find(o=>o.kind==='applicable-controls').citations.length,1);
 assert.equal(r.review.citationCompactions[0].original.length,9);assert.equal(r.review.sharedControlApplications[0].citations.length,8);
 // Unsupported source, oversized original lists and genuinely distinct ranges
 // still fail; this is not an increased citation allowance or truncation.
 const unseen=structuredClone(v);unseen.sharedControls[0].citations[0].endLine=21;assert.match(validateThreatBatch(unseen,batch,validateThreatAssessment).results[0].error,/outside case-owned/);
 const tooMany=structuredClone(v);edit(tooMany.cases[0],a=>a.engineering.obligations.find(o=>o.kind==='applicable-controls').citations=Array.from({length:9},()=>({recordId:id,startLine:1,endLine:1})));assert.match(validateThreatBatch(tooMany,batch,validateThreatAssessment).results[0].error,/eight original/);
 const disjoint=structuredClone(v);edit(disjoint.cases[0],a=>a.engineering.obligations.find(o=>o.kind==='applicable-controls').citations=[{recordId:id,startLine:1,endLine:1}]);assert.match(validateThreatBatch(disjoint,batch,validateThreatAssessment).results[0].error,/eight citations/);
});
test('reference batching preserves subjects from all six STRIDE categories through separate challenges',async t=>{
 const f=await fixture(t),categories=['Spoofing','Tampering','Repudiation','Information Disclosure','Denial of Service','Elevation of Privilege'],passes=new Map();
 const issues=categories.map((category,n)=>({id:'case'+(n+1),sourceId:'case'+(n+1),origin:'analysis',category,locations:[]}));
 await reviewSectionThreats(f.manifest,f.model,{...f.options,candidateIssues:issues,packetBuilder:async(m,mf,root,issue)=>({...packet(Number(issue.id.slice(4))),context:{profile:'fixture',category:issue.category}}),fetchImpl:async(_,req)=>{
  const wire=expandEvidence(JSON.parse(JSON.parse(req.body).messages[0].content));for(const c of wire.cases){const category=c.packet.context.category ?? wire.sharedContext.category;assert.equal(category,issues.find(i=>i.id===c.caseId).category);passes.set(c.caseId,(passes.get(c.caseId)||0)+1);}return response(referenceAnswer(wire));
 }});
 assert.equal(f.model.threatValidation.pending,0);assert.equal(f.model.threatValidation.entries.length,6);for(const issue of issues){assert.equal(passes.get(issue.id),2);assert.ok(f.model.threatValidation.entries.find(e=>e.issueId===issue.id).challengeCompleted);}
});
test('a supplied same-file window alias resolves exact lines without accepting unseen or sibling entry evidence',()=>{
 const p=packet(1);p.records.push({...rec('control-header','control.py'),startLine:10,endLine:11,lines:[{line:10,text:'# header'},{line:11,text:'# no implementation'}]});const batch=threatBatch([{caseId:'case1',packet:p}]);
 const v=referenceAnswer(batch.packet),header=batch.packet.records.find(r=>r.startLine===10);
 v.sharedControls[0].citations[0].recordId=header.id;
 const result=validateThreatBatch(v,batch,validateThreatAssessment).results[0];assert.equal(result.review.assessment,'static-supported');assert.ok(result.review.referenceResolutions.some(r=>r.resolvedRecordId==='control'&&r.startLine===1&&r.endLine===2));
 for(const change of [x=>x.sharedControls[0].citations[0].recordId='invented',x=>x.sharedControls[0].citations[0].endLine=9]){const bad=structuredClone(v);change(bad);assert.match(validateThreatBatch(bad,batch,validateThreatAssessment).results[0].error,/outside case-owned/);}
 const different=structuredClone(batch);different.items[0].packet.records.find(r=>r.id==='control-header').blobSha256='different-version';assert.match(validateThreatBatch(v,different,validateThreatAssessment).results[0].error,/outside case-owned/);
 const wrongRoute=structuredClone(v);edit(wrongRoute.cases[0],a=>{for(const o of a.engineering.obligations.filter(o=>['entry','path-binding'].includes(o.kind)))o.citations=[{recordId:header.id,startLine:1,endLine:2}];});assert.match(validateThreatBatch(wrongRoute,batch,validateThreatAssessment).results[0].error,/primary operation/);
});
test('uncertain disposition goes to independent review and a newly positive conclusion needs its own challenge',async t=>{
 const f=await fixture(t);let calls=0;const options={...f.options,candidateIssues:f.options.candidateIssues.slice(0,1),budget:1,fetchImpl:async(_,req)=>{calls++;const wire=expandEvidence(JSON.parse(JSON.parse(req.body).messages[0].content)),v=referenceAnswer(wire);if(calls===1)edit(v.cases[0],a=>a.assessment='needs-context');else {assert.ok(wire.cases[0].packet.decisionChallenge);assert.equal(wire.cases[0].packet.previousValidationFailure,undefined);}return response(v);}};
 await reviewSectionThreats(f.manifest,f.model,options);let e=f.model.threatValidation.entries[0];assert.equal(e.assessment,'needs-context');assert.ok(e.decisionReviewRequired&&e.challengePending);assert.equal(f.model.threatValidation.pending,1);
 await reviewSectionThreats(f.manifest,f.model,options);e=f.model.threatValidation.entries[0];assert.equal(e.assessment,'not-assessed');assert.ok(e.positiveChallengeRefresh&&e.challengePending);assert.equal(f.model.threatValidation.pending,1);
 await reviewSectionThreats(f.manifest,f.model,options);e=f.model.threatValidation.entries[0];assert.equal(e.assessment,'static-supported');assert.ok(e.challengeCompleted);assert.equal(f.model.threatValidation.pending,0);assert.equal(calls,3);
});
test('shared source is sent once while every case retains its own citation ownership and applicability',()=>{
 const batch=threatBatch([1,2].map(n=>({caseId:'case'+n,packet:packet(n)})));assert.equal(batch.packet.records.length,3);assert.equal(batch.packet.sharedRecordIds.length,1);
 const result=validateThreatBatch(answer(batch.packet),batch,validateThreatAssessment);assert.ok(result.results.every(r=>r.review.assessment==='static-supported'));
 assert.ok(result.results.every(r=>r.review.sharedControlApplications.length===1));assert.equal(result.results[0].review.trace[0].recordId,'entry1');
 const v=answer(batch.packet);edit(v.cases[1],a=>a.evidenceReview.trace[0].recordId=batch.packet.cases[0].recordIds[0]);const mixed=validateThreatBatch(v,batch,validateThreatAssessment);assert.ok(mixed.results[0].review);assert.match(mixed.results[1].error,/validation/);
 const unbound=answer(batch.packet);unbound.cases[0].controlApplications[0].bindingCitations=[{recordId:batch.packet.sharedRecordIds[0],startLine:1,endLine:1}];assert.match(validateThreatBatch(unbound,batch,validateThreatAssessment).results[0].error,/entry and path-binding/);
 const missing=answer(batch.packet);missing.cases.pop();const partial=validateThreatBatch(missing,batch,validateThreatAssessment);assert.ok(partial.results[0].review);assert.match(partial.results[1].error,/missing or duplicate/);
});
test('uncertain controls and cross-case assumptions cannot settle another path',()=>{
 const batch=threatBatch([1,2].map(n=>({caseId:'case'+n,packet:packet(n)}))),v=answer(batch.packet);v.cases[0].controlApplications[0].effect='unresolved';assert.match(validateThreatBatch(v,batch,validateThreatAssessment).results[0].error,/unresolved control/);
 v.cases[0].controlApplications[0].effect='enforces';v.sharedControls[0].citations[0].recordId=batch.packet.cases[0].recordIds[0];const r=validateThreatBatch(v,batch,validateThreatAssessment);assert.match(r.results[0].error,/control obligation/);assert.match(r.results[1].error,/control obligation/);
 const unknown=answer(batch.packet);unknown.cases[0].caseId='invented';assert.throws(()=>validateThreatBatch(unknown,batch,validateThreatAssessment),/unknown case/);
});
async function fixture(t){const f=await reportFixture();t.after(()=>fs.rm(f.dir,{recursive:true,force:true}));const options={sourceRoot:f.root,config:{provider:'anthropic',model:'fixture',apiKey:'fixture-key',compactEvidence:true},candidateIssues:[1,2,3,4].map(n=>({id:'case'+n,sourceId:'case'+n,origin:'analysis',locations:[]})),batchSize:4,contextKeyOverride:'fixture-context',systemPrompt:THREAT_ASSESSMENT_PROMPT,challengePrompt:THREAT_CHALLENGE_PROMPT,responseSchema:THREAT_ASSESSMENT_SCHEMA,validateResponse:validateThreatAssessment,packetBuilder:async(m,mf,root,issue)=>packet(Number(issue.id.slice(4))),budget:20};return {...f,options};}
test('cold calibration and adaptive batches retain every challenge and one usage charge per dispatch',async t=>{
 const f=await fixture(t);let calls=0;await reviewSectionThreats(f.manifest,f.model,{...f.options,fetchImpl:async(_,req)=>{calls++;const body=JSON.parse(req.body);assert.ok(body.max_tokens<=16384);return response(answer(expandEvidence(JSON.parse(body.messages[0].content))));}});
 assert.equal(calls,4);assert.equal(f.model.threatValidation.pending,0);assert.ok(f.model.threatValidation.entries.every(e=>e.challengeCompleted&&e.draftAssessment.assessment==='static-supported'));
 assert.equal(f.model.usageLedger.attempts.length,4);assert.equal(f.model.usageLedger.attempts.reduce((n,a)=>n+a.usage.totalTokens,0),480);assert.ok(f.model.threatValidation.entries.every(e=>!e.usage));assert.equal(f.model.threatValidation.batching.caseAssessments,8);
});
test('one invalid case cannot discard siblings, and budget counts requests not cases',async t=>{
 const f=await fixture(t);f.model.usageLedger={version:1,attempts:['assessment','challenge'].map(stage=>({id:'seed-'+stage,status:'succeeded',usage:{outputTokens:1000},batchPolicy:{key:calibrationKey(f.options.config,(stage==='assessment'?THREAT_ASSESSMENT_PROMPT:THREAT_CHALLENGE_PROMPT)+THREAT_BATCH_PROMPT,stage,THREAT_ASSESSMENT_SCHEMA),observed:[{tokens:1000,workUnits:7}]}}))};
 let calls=0;const send=async(_,req)=>{calls++;const v=answer(expandEvidence(JSON.parse(JSON.parse(req.body).messages[0].content)));if(calls===1)edit(v.cases[0],a=>a.evidenceReview.trace[0].recordId='invented');return response(v);};
 await reviewSectionThreats(f.manifest,f.model,{...f.options,budget:1,fetchImpl:send});assert.equal(calls,1);assert.equal(f.model.threatValidation.entries.filter(e=>e.assessment==='failed').length,1);assert.equal(f.model.threatValidation.entries.filter(e=>e.challengePending).length,3);
 await reviewSectionThreats(f.manifest,f.model,{...f.options,fetchImpl:send});assert.equal(f.model.threatValidation.pending,0);assert.ok(f.model.threatValidation.entries.every(e=>e.challengeCompleted));assert.ok(calls<=5);
});
test('provider failures retain honest pending cases and cancellation stays resumable',async t=>{
 const f=await fixture(t);await reviewSectionThreats(f.manifest,f.model,{...f.options,fetchImpl:async()=>Response.json({}, {status:403})});assert.equal(f.model.threatValidation.callsThisRun,1);assert.equal(f.model.threatValidation.pending,4);assert.equal(f.model.usageLedger.attempts[0].status,'failed');
 const controller=new AbortController();controller.abort();const model=structuredClone(f.model);await reviewSectionThreats(f.manifest,model,{...f.options,signal:controller.signal,fetchImpl:()=>{throw Error('No dispatch');}});assert.equal(model.threatValidation.callsThisRun,0);assert.equal(model.threatValidation.status,'cancelled');
});
test('redacted shared controls and invalid embedded JSON cannot become evidence',()=>{
 const batch=threatBatch([1,2].map(n=>({caseId:'case'+n,packet:packet(n)}))),v=answer(batch.packet);
 v.cases[0].assessmentJson='{broken';assert.match(validateThreatBatch(v,batch,validateThreatAssessment).results[0].error,/invalid assessment JSON/);
 v.cases[0]=answer(batch.packet).cases[0];batch.items[0].packet.records[1].lines[0].text='[private key omitted]';assert.match(validateThreatBatch(v,batch,validateThreatAssessment).results[0].error,/redacted/);
 const enumValue=answer(batch.packet);edit(enumValue.cases[1],a=>a.assessment='confirmed-vulnerability');assert.ok(validateThreatBatch(enumValue,batch,validateThreatAssessment).results[1].error,'Local enum validation remains mandatory despite a small provider grammar');
});
test('oversized and unrelated source bundles split without dropping cases or challenges',async t=>{
 const f=await fixture(t);let calls=0;await reviewSectionThreats(f.manifest,f.model,{...f.options,packetBuilder:async(m,mf,root,issue)=>{const p=packet(Number(issue.id.slice(4)));p.context.large='x'.repeat(85000)+issue.id;return p;},fetchImpl:async(_,req)=>{calls++;const p=expandEvidence(JSON.parse(JSON.parse(req.body).messages[0].content));assert.equal(p.cases.length,1);return response(answer(p));}});
 assert.equal(calls,8);assert.equal(f.model.threatValidation.pending,0);assert.ok(f.model.threatValidation.entries.every(e=>e.challengeCompleted));
});
test('batched cache replays both independent passes without dispatch or fabricated token usage',async t=>{
 const f=await fixture(t),{LocalReviewCache}=await import('../src/local-review-cache.mjs'),initial=structuredClone(f.model),cache=new LocalReviewCache(f.dir+'/batch-cache.sqlite');let calls=0;try {
 const config={...f.options.config,localReviewCache:cache,localReviewContext:'section-fixture'},send=async(_,req)=>{calls++;return response(referenceAnswer(expandEvidence(JSON.parse(JSON.parse(req.body).messages[0].content))));};
 await reviewSectionThreats(f.manifest,f.model,{...f.options,config,fetchImpl:send});assert.equal(calls,4);
 await reviewSectionThreats(f.manifest,initial,{...f.options,config,fetchImpl:()=>{throw Error('Must reuse');}});assert.equal(initial.threatValidation.callsThisRun,0);assert.equal(initial.threatValidation.pending,0);assert.equal(initial.usageLedger.attempts.length,0);assert.equal(cache.stats.hits,4);
 } finally {cache.close();}
});
test('concise reports keep every prerequisite, action and citation without mutating the saved assessment',async()=>{
 const {threatBriefHtml,threatSupportingHtml}=await import('../src/system-exports.mjs');const a=validateThreatAssessment(assessment(packet(1).records),packet(1));const eng={...a.engineering,conditions:[{statement:'The caller can reach this route.',requiredAnswer:'yes'},{statement:'An upstream control enforces admin membership.',requiredAnswer:'no'}]};const t={name:'Original speculative title',validation:{actor:'User',impact:'A persistent write',engineering:eng,remediation:{codeFix:'Enforce authorization at the handler.',validation:'Reject a non-admin caller.'}},decisionPath:{actor:'User',access:'Network access',pathStatus:'Code argument recorded',interpretation:'Static',stages:[],declaredExposure:'Conditional',runtime:'Not tested',consistency:{status:'consistent',reason:'Cited'},boundaries:[],repositories:['service']}};const before=JSON.stringify(t),html=threatBriefHtml(t);
 assert.match(html,/Applies only when all conditions hold/);assert.match(html,/Required: no/);assert.match(html,/Enforce authorization at the handler/);assert.match(html,/Reject a non-admin/);assert.match(html,/Full path, opposing evidence/);assert.match(html,/route1.py:1–1/);assert.ok(!html.includes('Original speculative title'));assert.equal(JSON.stringify(t),before);
 t.validation.trace=[{role:'input',reason:'Exact unshortened input explanation.',repository:'service',path:'route1.py',line:1,endLine:2}];t.validation.controls=[{reason:'Exact opposing control explanation.',repository:'service',path:'control.py',line:1,endLine:2}];
 const revised={...t,sourceConclusion:{statement:'Reviewer conclusion',condition:'Reviewed condition',nextAction:'Reviewed fix'}};const appendix=threatSupportingHtml(revised);assert.ok(appendix.includes(eng.conclusion));assert.match(appendix,/The caller can reach this route/);assert.match(appendix,/Enforce authorization at the handler/);assert.match(appendix,/not additional reviewer-approved facts/);assert.match(appendix,/Exact unshortened input explanation/);assert.match(appendix,/Exact opposing control explanation/);assert.match(appendix,/route1.py:1–2/);
});
test('shared control window aliases preserve original ownership and missing primary source fails closed',()=>{
 const p1=packet(1),p2=packet(2);p2.records[1].reason='A different retrieval role';p2.records[1].id='other-window';const batch=threatBatch([{caseId:'case1',packet:p1},{caseId:'case2',packet:p2}]),v=answer(batch.packet);
 edit(v.cases[1],a=>a.engineering.obligations.find(o=>o.kind==='applicable-controls').citations[0].recordId=v.sharedControls[0].citations[0].recordId);
 const good=validateThreatBatch(v,batch,validateThreatAssessment);assert.ok(good.results.every(r=>r.review));assert.equal(good.results[1].review.sharedControlApplications[0].citations[0].recordId,'other-window');
 const missingPrimary=threatBatch([{caseId:'case2',packet:{...p2,records:[p2.records[1]]}}]);assert.match(validateThreatBatch(answer(missingPrimary.packet),missingPrimary,validateThreatAssessment).results[0].error,/primary operation/);
});
test('additional verified control source can be shared without substituting a sibling entry or clearing gaps',()=>{
 const p1=packet(1),p2=packet(2);p2.records[1]={...p2.records[1],startLine:2,lines:[p2.records[1].lines[1]]};
 const batch=threatBatch([{caseId:'case1',packet:p1},{caseId:'case2',packet:p2}]),v=answer(batch.packet),control=batch.packet.records.find(r=>r.path==='control.py'&&r.startLine===1);
 edit(v.cases[1],a=>{a.engineering.obligations.find(o=>o.kind==='applicable-controls').citations=[{recordId:control.id,startLine:1,endLine:2,reason:'Full supporting control implementation'}];a.evidenceReview.controls=[{recordId:control.id,startLine:1,endLine:2,reason:'Full implementation'}];});
 assert.ok(validateThreatBatch(v,batch,validateThreatAssessment).results.every(r=>r.review));
 assert.ok(batch.items[1].packet.records.some(r=>r.batchSupportingSource&&r.id===control.id),'Shared source provenance is retained for saved evidence and restart checks');
 const stolen=structuredClone(v);edit(stolen.cases[1],a=>{for(const o of a.engineering.obligations.filter(o=>['entry','path-binding'].includes(o.kind)))o.citations=[{recordId:batch.packet.cases[0].entryRecordIds[0],startLine:1,endLine:1,reason:'Wrong route'}];});
 assert.match(validateThreatBatch(stolen,batch,validateThreatAssessment).results[1].error,/primary operation/);
 batch.items[1].packet.gaps.push({reason:'Required implementation unavailable'});assert.equal(validateThreatBatch(v,batch,validateThreatAssessment).results[1].review.assessment,'needs-context');
 const unseen=structuredClone(v);edit(unseen.cases[0],a=>a.evidenceReview.controls[0].endLine=3);assert.match(validateThreatBatch(unseen,batch,validateThreatAssessment).results[0].error,/validation/);
});
test('supporting candidate locations cannot replace the actual interface entry anchor',()=>{
 const p=packet(1);p.primaryOperationLocations=[...p.candidate.locations];p.candidate.locations.push({repository:'service',path:'control.py',line:1});
 const batch=threatBatch([{caseId:'case1',packet:p}]),v=answer(batch.packet);
 edit(v.cases[0],a=>{for(const o of a.engineering.obligations.filter(o=>['entry','path-binding'].includes(o.kind)))o.citations=[{recordId:batch.packet.sharedRecordIds[0] || batch.packet.records.find(r=>r.path==='control.py').id,startLine:1,endLine:1,reason:'A helper is not the case entry'}];});
 assert.match(validateThreatBatch(v,batch,validateThreatAssessment).results[0].error,/primary operation/);
});

test('non-applicability cites registration evidence without pretending an unused control is on the path',()=>{
 const batch=threatBatch([{caseId:'case1',packet:packet(1)}]),v=answer(batch.packet),app=v.cases[0].controlApplications[0];app.effect='not-applicable';app.bindingCitations=[{recordId:batch.packet.records.find(r=>r.path==='control.py').id,startLine:1,endLine:2}];
 assert.equal(validateThreatBatch(v,batch,validateThreatAssessment).results[0].review.assessment,'static-supported');
 app.bindingCitations=[{recordId:batch.packet.cases[0].entryRecordIds[0],startLine:1,endLine:1}];assert.match(validateThreatBatch(v,batch,validateThreatAssessment).results[0].error,/non-applicability/);
});
test('batch size uses transmitted source bytes, retaining every line and case under the wire limit',async t=>{
 const f=await fixture(t);let calls=0;
 const build=async(m,mf,root,issue)=>{const n=Number(issue.id.slice(4)),p=packet(n);p.candidate.locations=[{repository:'service',path:'shared-route.py',line:1}];p.records[0]={...rec('entry'+n,'shared-route.py'),basis:'case '+n,endLine:200,lines:Array.from({length:200},(_,i)=>({line:i+1,text:'x'.repeat(240)}))};return p;};
 const packets=await Promise.all(f.options.candidateIssues.map(async issue=>({caseId:issue.id,packet:await build(null,null,null,issue)})));assert.ok(threatBatch(packets).stats.batchBytes>160000);
 await reviewSectionThreats(f.manifest,f.model,{...f.options,packetBuilder:build,fetchImpl:async(_,req)=>{calls++;const wire=JSON.parse(JSON.parse(req.body).messages[0].content),p=expandEvidence(wire);assert.ok([1,3].includes(p.cases.length));assert.equal(p.records.filter(r=>r.path==='shared-route.py').length,p.cases.length);assert.ok(p.records.filter(r=>r.path==='shared-route.py').every(r=>r.lines.length===200&&r.lines[199].text==='x'.repeat(240)));return response(answer(p));}});
 assert.equal(calls,4);assert.equal(f.model.threatValidation.pending,0);assert.ok(f.model.threatValidation.entries.every(e=>e.challengeCompleted));
});
test('a shared pair cannot pull an unrelated third case into its batch',async t=>{
 const f=await fixture(t);const groups=[];
 await reviewSectionThreats(f.manifest,f.model,{...f.options,packetBuilder:async(m,mf,root,issue)=>{const n=Number(issue.id.slice(4)),p=packet(n);if(n>2)p.records[1]={...rec('other-control','control.py'),blobSha256:'different-source-hash',basis:'Other application'};return p;},fetchImpl:async(_,req)=>{const p=expandEvidence(JSON.parse(JSON.parse(req.body).messages[0].content));groups.push(p.cases.map(c=>c.caseId));return response(answer(p));}});
 assert.deepEqual(groups,[['case1'],['case1'],['case2'],['case2'],['case3','case4'],['case3','case4']]);assert.equal(f.model.threatValidation.pending,0);
});

test('cold sizing learns from actual responses instead of a fixed case count',async t=>{
 const f=await fixture(t),groups=[];delete f.options.batchSize;
 await reviewSectionThreats(f.manifest,f.model,{...f.options,fetchImpl:async(_,req)=>{const p=expandEvidence(JSON.parse(JSON.parse(req.body).messages[0].content));groups.push(p.cases.map(c=>c.caseId));return response(answer(p));}});
 assert.deepEqual(groups,[['case1'],['case1'],['case2','case3','case4'],['case2','case3','case4']]);assert.equal(f.model.threatValidation.pending,0);assert.ok(f.model.threatValidation.entries.every(e=>e.challengeCompleted));
});

test('evidence budgets choose one, two or four without weakening the case contract',()=>{
 const config={provider:'anthropic-gateway',model:'approved',baseUrl:'https://gateway.example/api',compactEvidence:true},prompt='same',stage='assessment',items=[1,2,3,4].map(n=>({caseId:'case'+n,packet:packet(n)}));
 const sample=tokens=>[{status:'succeeded',usage:{outputTokens:tokens},batchPolicy:{key:calibrationKey(config,prompt,stage),observed:[{tokens,workUnits:7}]}}];
 assert.equal(batchPolicy(items.slice(0,2),{config,prompt,stage}).reason,'calibrating-response-size');
 assert.equal(batchPolicy(items,{config,prompt,stage,attempts:sample(2000)}).admitted,true);
 assert.equal(batchPolicy(items.slice(0,2),{config,prompt,stage,attempts:sample(4500)}).admitted,true);
 assert.equal(batchPolicy(items.slice(0,3),{config,prompt,stage,attempts:sample(4500)}).reason,'response-capacity');
 assert.equal(batchPolicy(items.slice(0,2),{config:{...config,baseUrl:'https://other.example/api'},prompt,stage,attempts:sample(2000)}).reason,'calibrating-response-size');
 assert.equal(batchPolicy(items.slice(0,2),{config,prompt,stage:'challenge',attempts:sample(2000)}).reason,'calibrating-response-size');
 const failed=sample(2000);failed[0].status='failed';assert.equal(batchPolicy(items.slice(0,2),{config,prompt,stage,attempts:failed}).reason,'calibrating-response-size');
 items[1].old={assessment:'failed'};assert.equal(batchPolicy(items.slice(0,2),{config,prompt,stage,attempts:sample(2000)}).reason,'isolate-validation-retry');
});

test('a truncated individual response retries with more output capacity while preserving usage and its challenge',async t=>{
 const f=await fixture(t);f.options.candidateIssues=f.options.candidateIssues.slice(0,1);const limits=[];
 await reviewSectionThreats(f.manifest,f.model,{...f.options,fetchImpl:async(_,req)=>{const body=JSON.parse(req.body);limits.push(body.max_tokens);if(limits.length===1)return Response.json({stop_reason:'max_tokens',usage:{input_tokens:100,output_tokens:8192},content:[{type:'text',text:'{'}]});return response(answer(expandEvidence(JSON.parse(body.messages[0].content))));}});
 assert.deepEqual(limits,[8192,16384,8192]);assert.equal(f.model.threatValidation.pending,0);assert.equal(f.model.usageLedger.attempts.length,3);assert.equal(f.model.usageLedger.attempts[0].usage.outputTokens,8192);assert.ok(f.model.threatValidation.entries[0].challengeCompleted);
});

test('observed invalid siblings reduce future batch capacity without rejecting successful cases',()=>{
 const config={provider:'anthropic',model:'fixture',compactEvidence:true},prompt='same',stage='assessment',key=calibrationKey(config,prompt,stage),items=[1,2,3].map(n=>({caseId:'case'+n,packet:packet(n)}));
 const good={status:'succeeded',usage:{outputTokens:2000},batchPolicy:{key,observed:[{tokens:2000,workUnits:7}]}},bad={status:'failed',usage:{outputTokens:7000},batchPolicy:{key,caseCount:3},caseValidationFailures:['case3']};
 assert.equal(batchPolicy(items,{config,prompt,stage,attempts:[good,bad]}).reason,'observed-validation-capacity');assert.equal(batchPolicy(items.slice(0,2),{config,prompt,stage,attempts:[good,bad]}).admitted,true);
 bad.caseValidationFailures=['case1','case2','case3'];assert.equal(batchPolicy(items.slice(0,2),{config,prompt,stage,attempts:[good,bad]}).validationCeiling,1);assert.equal(batchPolicy(items.slice(0,1),{config,prompt,stage,attempts:[good,bad]}).admitted,true);
});
