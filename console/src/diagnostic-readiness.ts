import type {Instance} from './metrics';

interface AgentChoice {id:string;execution:string}
export function diagnosticInstances(fleet:Instance[]):Instance[]{
 return fleet.filter(vm=>/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(vm.latest.instanceId)
  &&fleet.filter(other=>other.latest.instanceId===vm.latest.instanceId).length===1);
}
export function diagnosticAgentAvailable(agents:AgentChoice[],id:string):boolean {
 const matches=agents.filter(agent=>agent.id===id);
 return matches.length===1&&matches[0].execution==='telemetry';
}
export function diagnosticReadiness(fleetReady:boolean,catalogReady:boolean,fleet:Instance[],agents:AgentChoice[],id:string,plan:string[]):string{
 if(!fleetReady)return 'Fleet telemetry is unavailable. Refresh before running diagnostics.';
 if(!id||!diagnosticInstances(fleet).some(vm=>vm.latest.instanceId===id))return 'Select a current, uniquely listed JVM.';
 if(!catalogReady)return 'Diagnostic agent catalog is unavailable. Refresh before running diagnostics.';
 if(!plan.length)return 'Choose at least one diagnostic agent.';
 if(!plan.every(step=>diagnosticAgentAvailable(agents,step)))return 'A selected diagnostic agent is unavailable. Review or edit the workflow after refreshing.';
 return '';
}
