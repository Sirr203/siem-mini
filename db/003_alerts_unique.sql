ALTER TABLE alerts
    ADD CONSTRAINT alerts_rule_log_unique UNIQUE (rule_id, log_id);