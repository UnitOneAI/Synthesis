import {sha} from './sources.mjs';
import {stableJson} from './local-review-cache.mjs';

export const THREAT_BATCH_VERSION='section-threat-batch-3';
export const THREAT_BATCH_PROMPT=`
BATCH CONTRACT overrides the single-case wire envelope: return {sharedControls, cases}. Each cases item is {caseId, assessmentJson, controlApplications}; assessmentJson is a JSON-encoded string containing the complete original single-case assessment object (assessment, caseDetails, evidenceReview, remediation, engineering). Encode that object once as a JSON string, not markdown. Its full schema is supplied in the assessmentJson description; the application parses and validates every field and source citation independently. Return exactly one item for every supplied caseId, never combine or omit threats. The shared records array supplies hash-checked source. A case may cite records in its recordIds, within each record's exact range. entryRecordIds identify this case's primary operation; supportingRecordIds are additional source from related cases, not proof that their routes or controls apply here. The input trace, established entry and established path-binding must each cite this case's entryRecordIds. Never substitute a sibling route. Merge sharedContext into each case packet.context. Original missing-source gaps remain unless the additional source actually resolves them.
Analyze a common control implementation once in sharedControls (id, conclusion, citations). For each case that uses it, return a separate controlApplications item (controlId, effect, reason, bindingObligations). bindingObligations explicitly references THIS case's engineering obligation kinds; do not repeat their citation lists. For enforces or ineffective use ["entry","path-binding","applicable-controls"]. For not-applicable use ["applicable-controls"], whose original citations must show registration or other control evidence excluding the helper. For unresolved use ["applicable-controls"] and keep that obligation missing with the precise unresolved binding. The application resolves these explicit references to the case's cited evidence and adds the referenced shared implementation citations to its applicable-controls evidence, then runs the complete source and binding validator. It does not create an entry/path, change an obligation status, or infer applicability. Cite entry, sensitive operation and path binding yourself. For applicable-controls, cite the route's registration/guards and explain their behavior; a referenced shared implementation need not be cited or explained again. A shared function name or repository is not proof of enforcement. Your reason must explain THIS route's control application, bypass, identity, configuration or ordering. "enforces" means this control applies on this path, not that every threat is ruled out. "ineffective", "not-applicable", and "unresolved" are distinct. Unresolved applicability must leave a missing applicable-controls obligation. If no reusable control is established, use an empty sharedControls array and assess the cases separately. Keep each result concise; never reduce category coverage or invent policy to save tokens.
For the independent challenge, challenge every case and every shared-control applicability from fresh source. The first pass and its shared conclusions are hypotheses, not evidence. Preserve an explicit outcome for every case.`;
const obj=properties=>({type:'object',additionalProperties:false,properties,required:Object.keys(properties)});
const str={type:'string'};
const citation=obj({recordId:str,startLine:{type:'integer'},endLine:{type:'integer'}});
// The local validator enforces enums. Avoid multiplying provider grammar states
// across nested variable-length case/control arrays. No validation is relaxed.
const grammarShape=v=>Array.isArray(v)?v.map(grammarShape):v&&typeof v==='object'?Object.fromEntries(Object.entries(v).filter(([k])=>k!=='enum').map(([k,x])=>[k,grammarShape(x)])):v;
export const batchSchema=assessment=>grammarShape(obj({
 sharedControls:{type:'array',items:obj({id:str,conclusion:str,citations:{type:'array',items:citation}})},
 cases:{type:'array',items:obj({caseId:str,assessmentJson:{type:'string',description:'JSON-encoded assessment object. Required schema: '+JSON.stringify(assessment)},controlApplications:{type:'array',items:obj({controlId:str,effect:{type:'string',enum:['enforces','ineffective','not-applicable','unresolved']},reason:str,bindingObligations:{type:'array',items:{type:'string',enum:['entry','path-binding','applicable-controls']}}})}})},
}));
function parseAssessment(text){if(typeof text!=='string'||text.length>100000)throw Error('Security assessment failed batch validation (bounded assessment JSON required)');try{return JSON.parse(text);}catch{throw Error('Security assessment failed batch validation (invalid assessment JSON)');}}
const mapRefs=(v,map)=>Array.isArray(v)?v.map(x=>mapRefs(x,map)):v&&typeof v==='object'?Object.fromEntries(Object.entries(v).map(([k,x])=>[k,k==='recordId'&&typeof x==='string'?(map.get(x)||x):mapRefs(x,map)])):v;
export function threatBatch(items) {
 const records=new Map(),owners=new Map(),maps=new Map();
 const contexts=items.map(x=>x.packet.context || {}),sharedContext={};
 for(const key of Object.keys(contexts[0] || {}))if(contexts.every(c=>stableJson(c[key])===stableJson(contexts[0][key])))sharedContext[key]=contexts[0][key];
 const cases=items.map(({caseId,packet})=>{
  const map=new Map(),ids=[];
  for(const r of packet.records){const key='r-'+sha(stableJson({...r,id:undefined})).slice(0,24);records.set(key,{...r,id:key});map.set(key,r.id);ids.push(key);if(!owners.has(key))owners.set(key,new Set());owners.get(key).add(caseId);}
  maps.set(caseId,map);
  const {records:_,context,primaryOperationLocations,...rest}=packet;
  return {caseId,recordIds:ids,packet:{...rest,context:Object.fromEntries(Object.entries(context || {}).filter(([k])=>!Object.hasOwn(sharedContext,k)))}};
 });
 const validationItems=items.map((item,index)=>{
  const c=cases[index],map=maps.get(item.caseId),originalIds=[...c.recordIds];
  const locations=item.packet.primaryOperationLocations ?? item.packet.candidate?.locations ?? [];
  const anchorRecords=item.packet.records.filter(r=>locations.some(l=>l.repository===r.repository&&l.path===r.path&&(!l.blobSha256||l.blobSha256===r.blobSha256)&&l.line>=r.startLine&&l.line<=r.endLine));
  c.entryRecordIds=originalIds.filter(id=>anchorRecords.some(r=>r.id===map.get(id)));
  c.supportingRecordIds=[...records.keys()].filter(id=>!originalIds.includes(id));
  c.recordIds=[...originalIds,...c.supportingRecordIds];
  // Additional context is explicit, hash-checked source already in this request.
  // It can establish a helper's behavior, never replace this case's entry/path.
  const extra=c.supportingRecordIds.map(id=>{map.set(id,id);return {...records.get(id),batchSupportingSource:true};});
  return {...item,entryRecordIds:new Set(anchorRecords.map(r=>r.id)),packet:{...item.packet,records:[...item.packet.records,...extra]}};
 });
 const packet={batchVersion:THREAT_BATCH_VERSION,purpose:'Related threats in one section; individual decisions and binding evidence required',sharedContext,records:[...records.values()],sharedRecordIds:[...owners].filter(([,ids])=>ids.size>1).map(([id])=>id),cases};
 return {packet,maps,items:validationItems,stats:{cases:items.length,originalBytes:items.reduce((n,x)=>n+Buffer.byteLength(JSON.stringify(x.packet)),0),batchBytes:Buffer.byteLength(JSON.stringify(packet)),sharedRecords:packet.sharedRecordIds.length}};
}
function bounded(v,label){if(typeof v!=='string'||!v.trim()||v.length>1600)throw Error('Security assessment failed batch validation ('+label+')');return v;}
function sourceRef(ref,records,sharedRecords=[],aliases){
 // Prefer the original case window when identical bytes have another pooled ID.
 // Otherwise require an explicitly supplied supporting record, never unseen lines.
 const named=records.find(r=>r.id===ref?.recordId)||sharedRecords.find(r=>r.id===ref?.recordId);
 const inRange=r=>r&&Number.isInteger(ref.startLine)&&Number.isInteger(ref.endLine)&&ref.startLine>=r.startLine&&ref.endLine<=r.endLine&&ref.endLine>=ref.startLine;
 const sameFile=r=>named&&typeof named.blobSha256==='string'&&r.repository===named.repository&&r.path===named.path&&r.blobSha256===named.blobSha256;
 // The immutable file/hash/line identity is authoritative when the model names
 // another supplied window of that very same file. Never resolve an invented
 // record, another file/hash, or a range absent from this case's supplied source.
 const r=records.find(r=>!r.batchSupportingSource&&r.id===ref?.recordId&&inRange(r))||records.find(r=>!r.batchSupportingSource&&sameFile(r)&&inRange(r))||records.find(r=>r.id===ref?.recordId&&inRange(r))||records.find(r=>sameFile(r)&&inRange(r));
 if(!r)throw Error('Security assessment failed batch validation (citation outside case-owned source)');
 if((r.lines||[]).some(l=>l.line>=ref.startLine&&l.line<=ref.endLine&&/\[(?:sensitive assignment|private key) omitted\]/.test(l.text)))throw Error('Security assessment failed batch validation (redacted control evidence)');
 if(named&&!inRange(named))aliases?.push({requestedRecordId:ref.recordId,resolvedRecordId:r.id,repository:r.repository,path:r.path,blobSha256:r.blobSha256,startLine:ref.startLine,endLine:ref.endLine,reason:'same immutable file; exact cited lines supplied in another window'});
 return {...ref,recordId:r.id,repository:r.repository,path:r.path,blobSha256:r.blobSha256};
}
function caseRefs(value,map,records,sharedRecords,aliases){
 if(Array.isArray(value))return value.map(v=>caseRefs(v,map,records,sharedRecords,aliases));
 if(!value||typeof value!=='object')return value;
 const result=Object.fromEntries(Object.entries(value).map(([k,v])=>[k,k==='recordId'&&typeof v==='string'?(map.get(v)||v):caseRefs(v,map,records,sharedRecords,aliases)]));
 if(typeof result.recordId==='string'&&Number.isInteger(result.startLine)&&Number.isInteger(result.endLine))result.recordId=sourceRef(result,records,sharedRecords,aliases).recordId;
 return result;
}
const overlaps=(a,b)=>(a.recordId===b.recordId||a.blobSha256&&a.blobSha256===b.blobSha256&&a.repository===b.repository&&a.path===b.path)&&a.startLine<=b.endLine&&b.startLine<=a.endLine;
// Resolve only explicit references into the original contract. No new source,
// status, route, or applicability conclusion is synthesized. Legacy explicit
// citation responses still take the unchanged validation path below.
function resolveControlReferences(row,controls) {
 const assessment=parseAssessment(row.assessmentJson),obligations=assessment.engineering?.obligations;
 // Enforce the provider's original bounds before expanding references. The
 // application must not make an oversized model answer appear compliant.
 if(obligations?.some(o=>Array.isArray(o.citations)&&o.citations.length>8))throw Error('Security assessment failed batch validation (at most eight original citations per code obligation)');
 if(!Array.isArray(row.controlApplications))return {assessment,applications:row.controlApplications};
 const original=structuredClone(obligations),applications=row.controlApplications.map(app=>{
  if(!Object.hasOwn(app,'bindingObligations'))return app;
  const names=app.bindingObligations,expected=['enforces','ineffective'].includes(app.effect)?['entry','path-binding','applicable-controls']:['applicable-controls'];
  if(Object.hasOwn(app,'bindingCitations')||!Array.isArray(names)||names.length!==expected.length||new Set(names).size!==names.length||expected.some(k=>!names.includes(k)))throw Error('Security assessment failed batch validation (explicit case obligation references required)');
  const selected=names.map(kind=>{const matches=original?.filter(o=>o.kind===kind);if(matches?.length!==1||!Array.isArray(matches[0].citations)||!matches[0].citations.length&&!(app.effect==='unresolved'&&matches[0].status==='missing'))throw Error('Security assessment failed batch validation (referenced case obligation needs original cited evidence)');return matches[0];});
  const found=controls.filter(c=>c.id===app.controlId);if(found.length!==1||!Array.isArray(found[0].citations)||!found[0].citations.length)throw Error('Security assessment failed batch validation (unknown or duplicate shared control)');
  // References identify which control implementation the case explicitly uses.
  // Preserve all original registration evidence and code gaps, including when
  // the control is unused or its applicability remains unresolved.
  const control=obligations.find(o=>o.kind==='applicable-controls');
  const refs=found[0].citations.map(r=>({...r,reason:app.reason}));
  control.citations=[...new Map([...control.citations,...refs].map(r=>[JSON.stringify([r.recordId,r.startLine,r.endLine]),r])).values()];
  let bindings=selected.filter(o=>app.effect==='not-applicable'||app.effect==='unresolved'||o.kind!=='applicable-controls').flatMap(o=>o.citations);
  // A known implementation with an unknown binding remains an explicit gap.
  // Its implementation citation is not evidence of applicability; the existing
  // unresolved validator below still requires needs-context + missing controls.
  if(app.effect==='unresolved'&&!bindings.length)bindings=refs;
  return {...app,bindingCitations:[...new Map(bindings.map(r=>[JSON.stringify([r.recordId,r.startLine,r.endLine]),r])).values()]};
 });
 return {assessment,applications};
}
function compactControlCitations(assessment) {
 const control=assessment.engineering?.obligations?.find(o=>o.kind==='applicable-controls');
 if(!Array.isArray(control?.citations))return [];
 const original=control.citations;
 // Every reference has already been resolved and range-checked. A contained
 // range adds no source lines: retain the covering citation and keep the exact
 // original ranges in the audit record. Never join disjoint ranges or files.
 const retained=original.filter((r,i)=>!original.some((c,j)=>i!==j&&c.recordId===r.recordId&&c.startLine<=r.startLine&&c.endLine>=r.endLine&&(c.startLine<r.startLine||c.endLine>r.endLine||j<i)));
 control.citations=retained;
 return original.length===retained.length?[]:[{kind:'applicable-controls',original,retained,reason:'Contained citations reference the same verified source lines'}];
}
export function validateThreatBatch(value,batch,validate) {
 if(!value||!Array.isArray(value.cases)||!Array.isArray(value.sharedControls)||value.cases.length>batch.items.length+4||value.sharedControls.length>12)throw Error('Security assessment failed batch validation (invalid envelope)');
 const expected=new Set(batch.items.map(i=>i.caseId));
 if(value.cases.some(c=>!expected.has(c.caseId)))throw Error('Security assessment failed batch validation (unknown case ID)');
 const results=[];
 for(const {caseId,packet,entryRecordIds} of batch.items)try {
  const rows=value.cases.filter(c=>c.caseId===caseId);if(rows.length!==1)throw Error('Security assessment failed batch validation (missing or duplicate case)');
  const row=rows[0],map=batch.maps.get(caseId),referenceResolutions=[];
  const resolved=resolveControlReferences(row,value.sharedControls);
  const normalized=caseRefs(resolved.assessment,map,packet.records,batch.packet.records,referenceResolutions);
  const citationCompactions=row.controlApplications?.some(a=>Object.hasOwn(a,'bindingObligations'))?compactControlCitations(normalized):[];
  const review=validate(normalized,packet),applications=[];
  for(const kind of ['entry','path-binding']){
   const obligation=review.engineering?.obligations.find(o=>o.kind===kind);
   if(obligation?.status!=='missing'&&!obligation?.citations.some(c=>entryRecordIds.has(c.recordId)))throw Error('Security assessment failed batch validation (entry and path-binding require this case primary operation)');
  }
  if(review.trace?.some(c=>c.role==='input')&&!entryRecordIds.has(review.trace.find(c=>c.role==='input').recordId))throw Error('Security assessment failed batch validation (input must cite this case primary operation)');
  if(!Array.isArray(resolved.applications)||resolved.applications.length>12)throw Error('Security assessment failed batch validation (control applications required)');
  const seen=new Set();
  for(const app of resolved.applications){
   if(seen.has(app.controlId))throw Error('Security assessment failed batch validation (duplicate control application)');seen.add(app.controlId);
   const controls=value.sharedControls.filter(c=>c.id===app.controlId);if(controls.length!==1)throw Error('Security assessment failed batch validation (unknown or duplicate shared control)');
   const c=controls[0];bounded(c.id,'control ID');bounded(c.conclusion,'control conclusion');bounded(app.reason,'binding reason');
   if(!['enforces','ineffective','not-applicable','unresolved'].includes(app.effect)||!Array.isArray(c.citations)||!c.citations.length||c.citations.length>8||!Array.isArray(app.bindingCitations)||!app.bindingCitations.length||app.bindingCitations.length>8)throw Error('Security assessment failed batch validation (bounded control and binding citations required)');
   const citations=c.citations.map(r=>sourceRef(mapRefs(r,map),packet.records,batch.packet.records,referenceResolutions)),bindings=app.bindingCitations.map(r=>sourceRef(mapRefs(r,map),packet.records,batch.packet.records,referenceResolutions));
   const obligations=review.engineering?.obligations || [];
   // Enforcement/ineffectiveness requires the path. Non-applicability instead
   // cites the registration/control evidence explaining why it is absent there.
   // Both retain the primary-operation entry/path checks above.
   if(['enforces','ineffective'].includes(app.effect)){
    for(const kind of ['entry','path-binding'])if(!bindings.some(r=>obligations.find(o=>o.kind===kind)?.citations.some(c=>overlaps(r,c))))throw Error('Security assessment failed batch validation (control reuse needs this case entry and path-binding citations)');
    if(!citations.some(r=>obligations.find(o=>o.kind==='applicable-controls')?.citations.some(c=>overlaps(r,c))))throw Error('Security assessment failed batch validation (shared control not cited by this case control obligation)');
   }
   if(app.effect==='not-applicable'&&!bindings.some(r=>obligations.find(o=>o.kind==='applicable-controls')?.citations.some(c=>overlaps(r,c))))throw Error('Security assessment failed batch validation (non-applicability requires this case control or registration evidence)');
   if(app.effect==='unresolved'&&(review.assessment!=='needs-context'||obligations.find(o=>o.kind==='applicable-controls')?.status!=='missing'))throw Error('Security assessment failed batch validation (unresolved control cannot settle a case)');
   applications.push({controlId:c.id,conclusion:c.conclusion,effect:app.effect,reason:app.reason,citations,bindingCitations:bindings,...(app.bindingObligations?{bindingObligations:app.bindingObligations}:{})});
  }
  results.push({caseId,review:{...review,sharedControlApplications:applications,referenceResolutions,citationCompactions}});
 }catch(error){results.push({caseId,error:error.message});}
 return {batchVersion:THREAT_BATCH_VERSION,results};
}
