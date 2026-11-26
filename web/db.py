import os

from psycopg_pool import ConnectionPool

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://siem:siem_pass@localhost:5432/siem")
pool = ConnectionPool(DATABASE_URL, open=False)