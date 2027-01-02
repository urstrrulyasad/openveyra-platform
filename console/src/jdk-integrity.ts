import type {JdkSelection} from './jdk-selection';

export const MAX_JDK_INTEGRITY_BYTES=1024;
const validVersion=(value:unknown):value is string=>typeof value==='string'&&/^[0-9][0-9A-Za-z._+-]{0,31}$/.test(value);
export interface JdkIntegrity {
 source:JdkSelection['source'];requestedVersion:string;resolution:JdkSelection['resolution'];matches:number;
 selectedVersion:string|null;major:number|null;result:'MATCH'|'MISMATCH'|'MISSING'|'AMBIGUOUS';
}
export function decodeJdkIntegrity(text:string):JdkIntegrity{
 if(new TextEncoder().encode(text).length>MAX_JDK_INTEGRITY_BYTES||text.includes('\\')||text.split(':').length!==10||!/"schemaVersion"\s*:\s*1\s*[,}]/.test(text))throw Error('Invalid JDK integrity report');
 const data=JSON.parse(text);
 if(!data||typeof data!=='object'||Array.isArray(data)||
    Object.keys(data).sort().join(',')!=='kind,major,matches,requestedVersion,resolution,result,schemaVersion,selectedVersion,source'||
    data.schemaVersion!==1||data.kind!=='openveyra-jdk-integrity'||
    !['PROJECT_PIN','USER_DEFAULT','BUILT_IN'].includes(data.source)||
    !validVersion(data.requestedVersion)||(data.source==='BUILT_IN'&&data.requestedVersion!=='21')||
    !Number.isSafeInteger(data.matches)||data.matches<0||data.matches>256||
    data.resolution!==(data.matches===0?'MISSING':data.matches===1?'UNIQUE':'AMBIGUOUS'))throw Error('Invalid JDK integrity metadata');
 if(data.resolution==='UNIQUE'){
  if(!['MATCH','MISMATCH'].includes(data.result)||!validVersion(data.selectedVersion)||
     !Number.isSafeInteger(data.major)||data.major<1||data.major>2147483647)throw Error('Invalid selected JDK version');
  const parts=data.selectedVersion.split(/[._+-]/);
  const major=parts[0]==='1'&&parts.length>1?parts[1]:parts[0];
  if(!/^[0-9]+$/.test(major)||Number(major)!==data.major||
     (/^[0-9]+$/.test(data.requestedVersion)?String(data.major)!==data.requestedVersion:data.selectedVersion!==data.requestedVersion))
   throw Error('Selection mismatch');
 }else if(data.result!==data.resolution||data.selectedVersion!==null||data.major!==null)throw Error('Invalid unresolved selection');
 return {source:data.source,requestedVersion:data.requestedVersion,resolution:data.resolution,matches:data.matches,
  selectedVersion:data.selectedVersion,major:data.major,result:data.result};
}
