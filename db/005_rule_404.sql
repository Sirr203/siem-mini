INSERT INTO rules (name, pattern, severity, enabled, threshold, window_seconds) VALUES
    ('404 burst', '\s404(\s|$)', 'MEDIUM', TRUE, 15, 60)
ON CONFLICT (name) DO NOTHING;