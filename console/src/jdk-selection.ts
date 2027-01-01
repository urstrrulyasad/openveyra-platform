/** The CLI file is operator-supplied metadata, not authenticated installation evidence. */
export const MAX_JDK_REPORT_BYTES=64*1024;
export interface JdkRow {version:string;major:number;default:boolean}
export interface JdkSelection {
 source:'PROJECT_PIN'|'USER_DEFAULT'|'BUILT_IN';
 version:string;
 previousDefault:string|null;
 resolution:'MISSING'|'UNIQUE'|'AMBIGUOUS';
 matches:number;
}

function validVersion(value:unknown):value is string {
 return typeof value==='string'&&/^[0-9][0-9A-Za-z._+-]{0,31}$/.test(value);
}

export function jdkInventory(raw:unknown):JdkRow[]{
 if(!Array.isArray(raw)||raw.length>4096)throw Error('Invalid JDK inventory');
 return raw.map(row=>{
  if(!row||!validVersion(row.version)||typeof row.default!=='boolean'||
     !Number.isSafeInteger(row.major)||row.major<1||row.major>2147483647)throw Error('Invalid JDK row');
  const parts=row.version.split(/[._+-]/);
  const major=parts[0]==='1'&&parts.length>1?parts[1]:parts[0];
  if(!/^[0-9]+$/.test(major)||Number(major)!==row.major)throw Error('Inconsistent JDK major');
  return {version:row.version,major:row.major,default:row.default};
 });
}

/** Match JdkManager's decimal-major vs exact version semantics. */
export function countMatches(rows:JdkRow[]|null,version:string):number|null {
 if(rows===null)return null;
 const major=/^[0-9]+$/.test(version);
 return rows.filter(row=>(major?String(row.major):row.version)===version).length;
}

// In this flat schema count separators outside strings to detect repeated
// keys before JSON.parse collapses them. Windows drive letters stay in strings.
function fieldCount(text:string):number{
 let quoted=false,fields=0;
 for(let i=0;i<text.length;i++){
  if(quoted&&text[i]==='\\')i++;
  else if(text[i]==='"')quoted=!quoted;
  else if(!quoted&&text[i]===':')fields++;
 }
 return fields;
}

function absolutePath(value:unknown):value is string{
 return typeof value==='string'&&value.length<=4096&&/^(?:\/|[a-z]:\\|\\\\)[^\x00-\x1f\x7f]+$/i.test(value);
}

export function decodeJdkSelection(text:string):JdkSelection{
 if(new TextEncoder().encode(text).length>MAX_JDK_REPORT_BYTES||fieldCount(text)!==6)throw Error('Invalid report');
 const data=JSON.parse(text);
 if(!data||typeof data!=='object'||Array.isArray(data)||
    Object.keys(data).sort().join(',')!=='candidates,pin,previousDefault,resolution,source,version')
  throw Error('Unexpected JDK fields');
 const {source,version,pin,previousDefault,resolution,candidates}=data;
 if(!['PROJECT_PIN','USER_DEFAULT','BUILT_IN'].includes(source)||
    !validVersion(version)||(previousDefault!==null&&!validVersion(previousDefault))||
    (source==='BUILT_IN'&&version!=='21')||
    (source==='PROJECT_PIN'?(!absolutePath(pin)||!/[\\/]\.openveyra-java-version$/.test(pin)):pin!==null)||
    !Array.isArray(candidates)||candidates.length>256||!candidates.every(absolutePath)||
    new Set(candidates).size!==candidates.length)
  throw Error('Invalid JDK metadata');
 const matches=candidates.length;
 if(resolution!==(matches===0?'MISSING':matches===1?'UNIQUE':'AMBIGUOUS'))throw Error('Inconsistent JDK resolution');
 // Do not return paths, file names or arbitrary fields to the component.
 return {source,version,previousDefault,resolution,matches};
}
