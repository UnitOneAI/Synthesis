import {sha} from './sources.mjs';
import {compactEvidence} from './evidence-transport.mjs';
import {threatBatch} from './threat-batch.mjs';

export const BATCH_POLICY_VERSION='evidence-budget-1';
export const BATCH_LIMITS=Object.freeze({maxCases:4,inputBytes:160000,outputTokens:16384,outputHeadroom:0.2,forecastMargin:1.25,coldCaseTokens:8192});
// Work units measure required explanation, not security severity or coverage.
const units=p=>4+(p.records?.length || 0)+(p.candidate?.interfaceIds?.length || 1)+(p.gaps?.length || 0)*2+(p.decisionChallenge?.priorConditions?.length || 0);
const wire=(items,compact)=>{const p=threatBatch(items).packet;return compact?compactEvidence(p).metrics.wireBytes:Buffer.byteLength(JSON.stringify(p));};
export function calibrationKey(config,prompt,stage,contract){return sha(JSON.stringify([BATCH_POLICY_VERSION,config.provider,config.model,config.baseUrl || '',config.apiVersion || '',!!config.structuredOutputs,!!config.compactEvidence,prompt,stage,contract]));}
export function batchPolicy(items,{config,prompt,stage,contract,attempts=[],maxCases=BATCH_LIMITS.maxCases}={}) {
 const key=calibrationKey(config,prompt,stage,contract),recent=attempts.filter(a=>a.batchPolicy?.key===key&&a.status!=='in-flight'&&a.usage?.outputTokens>0).slice(-20);
 const history=recent.filter(a=>a.status==='succeeded'&&a.batchPolicy.observed?.length);
 const validationCeiling=Math.min(maxCases,...recent.filter(a=>a.batchPolicy.caseCount>1&&a.caseValidationFailures?.length).map(a=>Math.max(1,a.batchPolicy.caseCount-a.caseValidationFailures.length)));
 const observations=history.flatMap(a=>a.batchPolicy.observed),peakCase=Math.max(0,...observations.map(o=>o.tokens)),peakUnit=Math.max(0,...observations.map(o=>o.tokens/o.workUnits));
 const estimates=items.map(i=>observations.length?Math.ceil(Math.max(peakCase,peakUnit*units(i.packet))*BATCH_LIMITS.forecastMargin):BATCH_LIMITS.coldCaseTokens);
 const bytes=wire(items,config.compactEvidence),separateBytes=items.reduce((n,i)=>n+wire([i],config.compactEvidence),0),savedBytes=separateBytes-bytes;
 const outputEstimate=estimates.reduce((a,b)=>a+b,0)+256,outputCeiling=Math.floor(BATCH_LIMITS.outputTokens*(1-BATCH_LIMITS.outputHeadroom));
 const batch=threatBatch(items),last=batch.packet.cases.at(-1),shared=items.length<2||last.recordIds.some(id=>!last.supportingRecordIds.includes(id)&&batch.packet.sharedRecordIds.includes(id));
 let reason='shared-evidence-fits';
 if(items.length===1)reason=observations.length?'individual-case':'calibrating-response-size';
 else if(items.some(i=>i.old?.assessment==='failed'))reason='isolate-validation-retry';
 else if(items.length>maxCases)reason='safety-ceiling';
 else if(items.length>validationCeiling)reason='observed-validation-capacity';
 else if(!shared)reason='no-shared-source';
 else if(bytes>BATCH_LIMITS.inputBytes)reason='input-size';
 else if(savedBytes<=0)reason='no-input-saving';
 else if(outputEstimate>outputCeiling)reason=observations.length?'response-capacity':'calibrating-response-size';
 const admitted=items.length===1||reason==='shared-evidence-fits';
 const outputTokenLimit=items.length>1||items.some(i=>/output-token budget/.test(i.old?.error || ''))||observations.length&&outputEstimate>8192*(1-BATCH_LIMITS.outputHeadroom)?BATCH_LIMITS.outputTokens:8192;
 return {version:BATCH_POLICY_VERSION,key,stage,outputTokenLimit,caseIds:items.map(i=>i.caseId),caseCount:items.length,admitted,reason,inputBytes:bytes,separateInputBytes:separateBytes,inputBytesAvoided:Math.max(0,savedBytes),estimatedOutputTokens:outputEstimate,outputCeiling,sampleRequests:history.length,validationCeiling,caseWorkUnits:items.map(i=>({caseId:i.caseId,workUnits:units(i.packet)})),limits:{...BATCH_LIMITS,maxCases}};
}
// Allocate reported response tokens by each returned case's serialized size.
// This is a planning estimate, never a fabricated per-case billing figure.
export function recordBatchObservation(attempt,value) {
 if(!attempt?.batchPolicy||!attempt.usage?.outputTokens||!Array.isArray(value?.cases))return;
 const lengths=value.cases.map(c=>({caseId:c.caseId,bytes:Buffer.byteLength(JSON.stringify(c))})),total=lengths.reduce((n,c)=>n+c.bytes,0);
 attempt.batchPolicy.observed=lengths.flatMap(c=>{const work=attempt.batchPolicy.caseWorkUnits.find(i=>i.caseId===c.caseId);return work&&total?[{caseId:c.caseId,workUnits:work.workUnits,tokens:Math.ceil(attempt.usage.outputTokens*c.bytes/total)}]:[];});
}
