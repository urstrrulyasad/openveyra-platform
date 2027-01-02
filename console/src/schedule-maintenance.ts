import type {Instance} from './metrics';

export const MAX_SCHEDULE_TARGET_AGE_MS=15*60*1000;
type Endpoint=Pick<Location,'protocol'|'hostname'|'port'>;
export interface ScheduleTarget {id:string;received:number;port:number}
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export function scheduleTarget(fleet:Instance[],id:string,location:Endpoint,now:number):ScheduleTarget|null {
 const port=Number(location.port);
 if(location.protocol!=='http:'||location.hostname!=='127.0.0.1'||!Number.isInteger(port)||port<1||port>65535||String(port)!==location.port||id.length!==36||!uuid.test(id))return null;
 const rows=fleet.filter(vm=>vm.latest.instanceId===id);
 if(rows.length!==1)return null;
 const {latest,history}=rows[0],received=latest.receivedAtEpochMs;
 if(!Number.isSafeInteger(now)||!Number.isSafeInteger(received)||received<=0||received>now||now-received>MAX_SCHEDULE_TARGET_AGE_MS
  ||history.length>60||history.some(s=>s.instanceId!==id)||history.at(-1)?.receivedAtEpochMs!==received
  ||history.filter(s=>s.receivedAtEpochMs===received).length!==1)return null;
 return {id,received,port};
}
export function scheduleCommands(name:string,oldId:string,target:ScheduleTarget|null):readonly string[]|null {
 if(!target||target.id.length!==36||oldId.length!==36||!uuid.test(target.id)||!uuid.test(oldId)||oldId===target.id||!(/^[A-Za-z0-9_-]{1,40}$/.test(name))||name.trim()!==name)return null;
 const prefix='openveyra manage flow ';
 return [prefix+'pause '+name,prefix+'list',prefix+'rebind '+name+' '+oldId+' '+target.id,prefix+'list',prefix+'resume '+name];
}
