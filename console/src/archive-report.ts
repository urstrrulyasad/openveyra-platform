/** Local-only inspection of the CLI scan envelope. An imported report is not authenticated evidence. */
export const MAX_SCAN_REPORT_BYTES=8*1024*1024;
const MAX_ROWS=200;
export interface ArchiveReport {
 components:{name:string;group:string;version:string}[];
 componentCount:number;
 evaluated:boolean;advisoryCount:number;coverageComplete:boolean;warnings:number;
 findingsCount:number;findings:string[];
 reviewCount:number;reviews:string[];
 known:number;unidentified:number;conflicts:number;conflictCoordinates:string[];
 migration:{target:number;base:number;newer:number;preview:number;versioned:number;invalid:number;outcome:string}|null;
}
function object(value:unknown):Record<string,unknown>{
 if(!value||typeof value!=='object'||Array.isArray(value))throw Error('Invalid scan object');
 return value as Record<string,unknown>;
}
function number(value:unknown):number{
 if(typeof value!=='number'||!Number.isSafeInteger(value)||value<0)throw Error('Invalid scan count');
 return value;
}
function boolean(value:unknown):boolean {
 if(typeof value!=='boolean')throw Error('Invalid scan flag');return value;
}
function text(value:unknown,allowEmpty=false):string{
 if(typeof value!=='string'||(!allowEmpty&&!value.length)||value.length>4096||/[\x00-\x1f\x7f]/.test(value))throw Error('Invalid scan text');
 return value;
}
function list(value:unknown):unknown[]{
 if(!Array.isArray(value)||value.length>10000)throw Error('Invalid scan array');return value;
}
function texts(value:unknown):string[]{return list(value).map(v=>text(v))}
export function decodeArchiveReport(raw:string):ArchiveReport{
 if(new TextEncoder().encode(raw).length>MAX_SCAN_REPORT_BYTES)throw Error('Report too large');
 const root=object(JSON.parse(raw)),bom=object(root['sbomInventory']),scan=object(root['vulnerabilityScan']),
  dep=object(root['dependencyAnalysis']),mig=object(root['migrationAnalysis']);
 if(bom['bomFormat']!=='CycloneDX'||bom['specVersion']!=='1.5'||bom['version']!==1||dep['agent']!=='dependency-analysis')
  throw Error('Unsupported report');
 const components=list(bom['components']).map(value=>{
  const c=object(value);return {name:text(c['name']),group:c['group']===undefined?'':text(c['group']),version:c['version']===undefined?'':text(c['version'])};
 });
 const evaluated=boolean(scan['vulnerabilitiesEvaluated']),loaded=boolean(scan['osvDatabaseLoaded']),
  advisoryCount=number(scan['advisoryCount']),coverageComplete=boolean(scan['coverageCompleteForSuppliedData']),
  findings=texts(scan['findings']),reviews=texts(scan['requiresReview']),warnings=number(scan['inventoryWarningCount']);
 if(evaluated!==loaded||findings.length!==number(scan['findingsCount'])||reviews.length!==number(scan['requiresReviewCount'])
   ||(!evaluated&&(advisoryCount!==0||coverageComplete||findings.length||reviews.length))
   ||(coverageComplete&&(!advisoryCount||reviews.length||warnings)))throw Error('Inconsistent scan status');
 const known=number(dep['knownCoordinates']),unidentified=number(dep['unidentifiedComponents']),
  conflicts=number(dep['versionConflictCount']),conflictCoordinates=texts(dep['conflictCoordinates']),truncated=boolean(dep['truncated']);
 if(known+unidentified!==components.length||conflictCoordinates.length>conflicts||(!truncated&&conflictCoordinates.length!==conflicts))
  throw Error('Inconsistent inventory counts');
 let migration:ArchiveReport['migration']=null;
 if(boolean(mig['evaluated'])){
  if(mig['agent']!=='java-migration'||mig['compatibilityCertified']!==false)throw Error('Unsupported migration report');
  const target=number(mig['targetJdk']),base=number(mig['baseHeaders']),newer=number(mig['newerHeaders']),outcome=text(mig['outcome']);
  if(![8,11,17,21,25].includes(target)||newer>base||!['newer-base-class-headers','manual-review-required','base-class-headers-within-target'].includes(outcome))
   throw Error('Invalid migration report');
  migration={target,base,newer,preview:number(mig['previewHeaders']),versioned:number(mig['versionedOrModuleHeaders']),invalid:number(mig['invalidHeaders']),outcome};
 }
 return {components:components.slice(0,MAX_ROWS),componentCount:components.length,evaluated,advisoryCount,coverageComplete,warnings,
  findingsCount:findings.length,findings:findings.slice(0,MAX_ROWS),reviewCount:reviews.length,reviews:reviews.slice(0,MAX_ROWS),
  known,unidentified,conflicts,conflictCoordinates:conflictCoordinates.slice(0,MAX_ROWS),migration};
}
