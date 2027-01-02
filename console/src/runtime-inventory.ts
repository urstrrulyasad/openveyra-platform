/** Offline review of the CLI's archive association result, not a raw JVM inventory. */
export const MAX_CORRELATION_BYTES=8192;
const topKeys=['source','snapshotAuthenticated','vulnerabilityReachabilityEstablished','observedClasses','unknownOriginClasses','truncated','archives'];
const rowKeys=['archiveIndex','sha256','snapshotArchiveMatch','reportedLoadedClassCount'];
function require(condition:unknown):asserts condition{if(!condition)throw Error('Invalid runtime correlation');}
function objectKeys(data:any,keys:string[]){
 return data&&typeof data==='object'&&!Array.isArray(data)&&Object.keys(data).length===keys.length&&keys.every(key=>Object.hasOwn(data,key));
}
function count(value:unknown):value is number{
 return typeof value==='number'&&Number.isInteger(value)&&value>=0&&value<=100000;
}
export interface RuntimeArchiveCorrelation{
 observedClasses:number;unknownOriginClasses:number;truncated:boolean;
 archives:{archiveIndex:number;sha256:string;snapshotArchiveMatch:boolean;reportedLoadedClassCount:number|null}[];
}
export function decodeRuntimeCorrelation(text:string):RuntimeArchiveCorrelation{
 // CLI emits only fixed plain strings and hex digests. Reject escapes and
 // count member separators before JSON.parse can collapse duplicate keys.
 require(new TextEncoder().encode(text).length<=MAX_CORRELATION_BYTES&&!text.includes('\\'));
 const data=JSON.parse(text);
 require(objectKeys(data,topKeys)&&data.source==='operator-supplied-runtime-inventory'&&
  data.snapshotAuthenticated===false&&data.vulnerabilityReachabilityEstablished===false&&
  count(data.observedClasses)&&count(data.unknownOriginClasses)&&data.unknownOriginClasses<=data.observedClasses&&
  typeof data.truncated==='boolean'&&Array.isArray(data.archives)&&data.archives.length>=1&&data.archives.length<=16);
 require(text.split(':').length===topKeys.length+data.archives.length*rowKeys.length+1&&
  text.match(/:\s*(?:0|[1-9][0-9]{0,5})\s*(?=[,}])/g)?.length===2+data.archives.length+
    data.archives.filter((row:any)=>row?.snapshotArchiveMatch===true).length);
 const countsByDigest=new Map<string,number|null>();
 let known=0;
 const archives=data.archives.map((row:any,index:number)=>{
  require(objectKeys(row,rowKeys)&&row.archiveIndex===index+1&&typeof row.sha256==='string'&&
   /^[a-f0-9]{64}$/.test(row.sha256)&&typeof row.snapshotArchiveMatch==='boolean');
  const value=row.reportedLoadedClassCount;
  require(row.snapshotArchiveMatch?count(value)&&value>0:value===null);
  // The CLI permits repeated inputs. Do not double count repeated digest
  // matches, but their reported association must agree.
  if(countsByDigest.has(row.sha256))require(countsByDigest.get(row.sha256)===value);
  else{
   countsByDigest.set(row.sha256,value);
   if(value!==null)known+=value;
  }
  require(known<=data.observedClasses-data.unknownOriginClasses);
  return {archiveIndex:row.archiveIndex,sha256:row.sha256,snapshotArchiveMatch:row.snapshotArchiveMatch,reportedLoadedClassCount:value};
 });
 return {observedClasses:data.observedClasses,unknownOriginClasses:data.unknownOriginClasses,truncated:data.truncated,archives};
}
