CREATE TABLE telemetry_sample (
  seq BIGSERIAL PRIMARY KEY,
  instance_id UUID NOT NULL,
  received_ms BIGINT NOT NULL CHECK (received_ms > 0),
  payload TEXT NOT NULL CHECK (length(payload) <= 4096)
);
CREATE INDEX telemetry_instance_seq ON telemetry_sample(instance_id, seq DESC);
CREATE INDEX telemetry_received ON telemetry_sample(received_ms);
CREATE TABLE telemetry_audit (
  seq BIGSERIAL PRIMARY KEY,
  occurred_ms BIGINT NOT NULL,
  role_name VARCHAR(16) NOT NULL,
  action VARCHAR(32) NOT NULL,
  instance_id UUID
);
