CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE INDEX IF NOT EXISTS idx_raw_logs_message_trgm
    ON raw_logs USING gin (message gin_trgm_ops);

ANALYZE raw_logs;
