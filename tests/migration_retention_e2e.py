"""Verify V1-to-V2 migration and age retention on a disposable CI database only."""
import json,os,pathlib,subprocess,socket,time,uuid
from e2e import request,expect,sample,stop,INGEST,READ
ROOT=pathlib.Path(__file__).resolve().parents[1]
def sql(text):
    env=dict(os.environ,PGPASSWORD=os.environ["OPENVEYRA_DB_PASSWORD"])
    return subprocess.run(["psql","-h","127.0.0.1","-p","5432","-U",os.environ["OPENVEYRA_DB_USER"],"-d","openveyra_test","-At","-v","ON_ERROR_STOP=1","-c",text],env=env,check=True,capture_output=True,text=True).stdout.strip()
def launch(p,target=None):
    env=dict(os.environ,OPENVEYRA_PORT=str(p),OPENVEYRA_INGEST_TOKEN=INGEST,OPENVEYRA_READ_TOKEN=READ)
    if target:env["SPRING_FLYWAY_TARGET"]=target
    else:env.pop("SPRING_FLYWAY_TARGET",None)
    child=subprocess.Popen(["java","-jar",str(ROOT/"enterprise/target/openveyra-enterprise-0.1.0-SNAPSHOT.jar")],env=env)
    for _ in range(160):
        try:
            if request(p,"/health")[0]==200:return child
        except OSError:pass
        if child.poll() is not None:break
        time.sleep(.25)
    stop(child);raise RuntimeError("Collector startup failed")
def main():
    if os.getenv("OPENVEYRA_TEST_DISPOSABLE_DB")!="1" or os.getenv("OPENVEYRA_DB_URL")!="jdbc:postgresql://127.0.0.1:5432/openveyra_test":raise RuntimeError("Disposable CI database required")
    expect(sql("SELECT to_regclass('public.telemetry_sample') IS NULL")=="t","fresh database")
    with socket.socket() as s:s.bind(("127.0.0.1",0));p=s.getsockname()[1]
    child=None
    try:
        child=launch(p,"1")
        expect(sql("SELECT version FROM flyway_schema_history WHERE success ORDER BY installed_rank DESC LIMIT 1")=="1","V1 migration applied")
        uid=str(uuid.uuid4());now=int(time.time()*1000);payload=sample(uid);payload["receivedAtEpochMs"]=now
        raw=json.dumps(payload,separators=(",",":")).replace("'","''")
        sql(f"INSERT INTO telemetry_sample(instance_id,received_ms,payload) VALUES ('{uid}',{now},'{raw}')")
        sql(f"INSERT INTO telemetry_audit(occurred_ms,role_name,action,instance_id) VALUES ({now},'INGEST','sample','{uid}')")
        stop(child);child=None
        child=launch(p)
        expect(sql("SELECT version FROM flyway_schema_history WHERE success ORDER BY installed_rank DESC LIMIT 1")=="2","V2 migration applied")
        fleet=json.loads(request(p,"/api/v1/instances",READ)[1])["instances"]
        expect(any(x["latest"]["instanceId"]==uid for x in fleet),"pre-existing V1 telemetry preserved in local tenant")
        expect(sql(f"SELECT tenant_id FROM telemetry_audit WHERE instance_id='{uid}'")=="local","V1 audit preserved in local tenant")
        sql(f"UPDATE telemetry_sample SET received_ms={now-16*60*1000} WHERE instance_id='{uid}'")
        fleet=json.loads(request(p,"/api/v1/instances",READ)[1])["instances"]
        expect(not any(x["latest"]["instanceId"]==uid for x in fleet),"expired sample omitted")
        expect(sql(f"SELECT count(*) FROM telemetry_sample WHERE instance_id='{uid}'")=="0","expired sample deleted from database")
        print("7 migration and retention acceptance checks passed")
    finally:stop(child)
if __name__=="__main__":main()
