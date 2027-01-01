-- Fleet history reads filter by tenant and order by insertion sequence.
-- The per-instance index cannot preserve ordering across multiple JVMs.
CREATE INDEX telemetry_tenant_seq ON telemetry_sample(tenant_id, seq);
