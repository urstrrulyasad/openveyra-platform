ALTER TABLE telemetry_sample ADD COLUMN tenant_id VARCHAR(64) NOT NULL DEFAULT 'local';
ALTER TABLE telemetry_audit ADD COLUMN tenant_id VARCHAR(64) NOT NULL DEFAULT 'local';
ALTER TABLE telemetry_sample ADD CONSTRAINT sample_tenant_format CHECK (tenant_id ~ '^[a-z0-9_-]{1,64}$');
ALTER TABLE telemetry_audit ADD CONSTRAINT audit_tenant_format CHECK (tenant_id ~ '^[a-z0-9_-]{1,64}$');
CREATE INDEX telemetry_tenant_instance_seq ON telemetry_sample(tenant_id,instance_id,seq DESC);
CREATE INDEX telemetry_audit_tenant_seq ON telemetry_audit(tenant_id,seq DESC);
