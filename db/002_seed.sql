-- Used to hash passwords directly in Postgres
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 3 log sources
INSERT INTO sources (name, type) VALUES
    ('nginx-main', 'nginx'),
    ('ssh-server', 'ssh'),
    ('demo-app',   'app')
ON CONFLICT (name) DO NOTHING;

-- 3 sample rules (pattern is a regex)
INSERT INTO rules (name, pattern, severity, enabled) VALUES
    ('Path traversal',  '\.\./',                                                   'CRITICAL', TRUE),
    ('SQL injection',   '(?i)union\s+select',                                      'CRITICAL', TRUE),
    ('Login failed',    '(?i)(failed password|login failed|authentication failure)', 'HIGH',     TRUE)
ON CONFLICT (name) DO NOTHING;

-- 1 admin user (password is for dev only, change it later)
INSERT INTO users (email, password_hash, role) VALUES
    ('admin@siem.local', crypt('admin123', gen_salt('bf')), 'admin')
ON CONFLICT (email) DO NOTHING;