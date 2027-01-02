/** Read-only aggregates from the local CLI. The file is not trusted or authenticated. */
export const MAX_AI_USAGE_BYTES=1024;
const recentKeys=['recentCompleted','recentFallback','recentReserved','recentDenied','recentLimitChanges'] as const;
const numericKeys=['schemaVersion','externalLimit','externalAttempts',...recentKeys] as const;
const keys=['kind','utcDate','localAttempts',...numericKeys];
export interface AiUsageSnapshot {
 schemaVersion:1;kind:'openveyra-ai-usage';utcDate:string;externalLimit:number;externalAttempts:number;
 localAttempts:string;recentCompleted:number;recentFallback:number;recentReserved:number;recentDenied:number;
 recentLimitChanges:number;remaining:number;
}

export function decodeAiUsage(text:string):AiUsageSnapshot{
 // This flat CLI schema has no colons or escapes in strings. Count keys before
 // JSON.parse can merge duplicates. Require decimal integer tokens so rounded
 // fractions and exponent notation cannot pass a post-parse integer check.
 if(new TextEncoder().encode(text).length>MAX_AI_USAGE_BYTES||text.includes('\\')||
    text.split(':').length!==keys.length+1||
    text.match(/:\s*(?:0|[1-9][0-9]{0,6})\s*(?=[,}])/g)?.length!==numericKeys.length)
  throw Error('Invalid AI usage report');
 const data=JSON.parse(text);
 if(!data||typeof data!=='object'||Array.isArray(data)||Object.keys(data).length!==keys.length||
    !keys.every(key=>Object.hasOwn(data,key))||data.kind!=='openveyra-ai-usage'||data.schemaVersion!==1||
    !numericKeys.every(key=>Number.isInteger(data[key])&&data[key]>=0&&data[key]<=1000000)||
    recentKeys.reduce((total,key)=>total+data[key],0)>64||
    typeof data.localAttempts!=='string'||!/^(0|[1-9][0-9]{0,18})$/.test(data.localAttempts)||
    BigInt(data.localAttempts)>9223372036854775807n||
    typeof data.utcDate!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(data.utcDate)||
    data.utcDate<'1970-01-01'||new Date(data.utcDate).toJSON()?.slice(0,10)!==data.utcDate)
  throw Error('Invalid AI usage report');
 return {...data,remaining:Math.max(0,data.externalLimit-data.externalAttempts)};
}
