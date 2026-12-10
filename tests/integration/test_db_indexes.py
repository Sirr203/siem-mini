import os

import psycopg

DB = os.getenv("DATABASE_URL", "postgresql://siem:siem_pass@localhost:5432/siem")


def test_trigram_index_exists_on_raw_logs_message():
    with psycopg.connect(DB, autocommit=True) as conn:
        row = conn.execute(
            "SELECT indexdef FROM pg_indexes WHERE indexname = 'idx_raw_logs_message_trgm'"
        ).fetchone()
    assert row is not None
    assert "gin_trgm_ops" in row[0]