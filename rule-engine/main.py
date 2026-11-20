import logging
import os
import signal
import time

import psycopg
import redis

from matcher import compile_rules, match_rules

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("rule-engine")

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://siem:siem_pass@localhost:5432/siem")
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
QUEUE_NAME = "logs:queue"
RULE_REFRESH_SECONDS = 10

running = True


def stop(signum, frame):
    global running
    logger.info("Stopping...")
    running = False


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)


def load_rules(conn):
    rows = conn.execute(
        "SELECT id, name, pattern, severity FROM rules WHERE enabled = TRUE"
    ).fetchall()
    return compile_rules(rows)


def process(conn, rules, log_id):
    row = conn.execute(
        "SELECT message, raw, host(ip) FROM raw_logs WHERE id = %s", (log_id,)
    ).fetchone()
    if row is None:
        logger.warning("Log %s not found in DB", log_id)
        return
    message, raw, ip = row
    text = message if not raw else f"{message}\n{raw}"
    matched = match_rules(rules, text)
    if matched:
        for r in matched:
            logger.info("MATCH log=%s ip=%s rule='%s' severity=%s", log_id, ip, r.name, r.severity)
    else:
        logger.info("no match log=%s", log_id)


def main():
    rds = redis.Redis.from_url(REDIS_URL, decode_responses=True)
    logger.info("rule-engine started, waiting for logs...")
    while running:
        try:
            with psycopg.connect(DATABASE_URL, autocommit=True) as conn:
                rules = load_rules(conn)
                last_refresh = time.time()
                logger.info("Loaded %d rules", len(rules))
                while running:
                    if time.time() - last_refresh > RULE_REFRESH_SECONDS:
                        rules = load_rules(conn)
                        last_refresh = time.time()
                    item = rds.brpop(QUEUE_NAME, timeout=5)
                    if item is None:
                        continue  # hết 5 giây không có log, lặp lại
                    _, log_id = item
                    process(conn, rules, int(log_id))
        except (psycopg.Error, redis.RedisError) as e:
            logger.error("Connection problem: %s. Retry in 3s", e)
            time.sleep(3)


if __name__ == "__main__":
    main()