ALTER TABLE rules
    ADD COLUMN IF NOT EXISTS threshold      INT NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS window_seconds INT NOT NULL DEFAULT 0;

UPDATE rules
SET threshold = 10, window_seconds = 300
WHERE name = 'Login failed';