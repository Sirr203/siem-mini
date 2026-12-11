import json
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
ALERT_CHANNEL = "alerts:new"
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
        "SELECT id, name, pattern, severity, threshold, window_seconds "
        "FROM rules WHERE enabled = TRUE"
    ).fetchall()
    return compile_rules(rows)


def threshold_reached(rds, rule, ip, log_id):
    """Count logs matching a rule per IP within the sliding window."""
    if rule.threshold <= 1:
        return True
    key = f"thr:{rule.id}:{ip or 'none'}"
    now = time.time()
    pipe = rds.pipeline()
    pipe.zadd(key, {str(log_id): now})
    pipe.zremrangebyscore(key, 0, now - rule.window_seconds)
    pipe.zcard(key)
    pipe.expire(key, rule.window_seconds)
    _, _, count, _ = pipe.execute()
    if count < rule.threshold:
        logger.info("below threshold rule='%s' ip=%s count=%d/%d",
                    rule.name, ip, count, rule.threshold)
        return False
    # Alert only once per window per IP
    return bool(rds.set(f"{key}:fired", 1, nx=True, ex=rule.window_seconds))


def process(conn, rds, rules, log_id):
    row = conn.execute(
        "SELECT message, raw, host(ip) FROM raw_logs WHERE id = %s", (log_id,)
    ).fetchone()
    if row is None:
        logger.warning("Log %s not found in DB", log_id)
        return
    message, raw, ip = row
    text = message if not raw else f"{message}\n{raw}"
    matched = match_rules(rules, text)
    if not matched:
        logger.info("no match log=%s", log_id)
        return

    for r in matched:
        if not threshold_reached(rds, r, ip, log_id):
            continue
        created = conn.execute(
            """
            INSERT INTO alerts (rule_id, log_id, ip, severity)
            VALUES (%s, %s, %s::inet, %s)
            ON CONFLICT (rule_id, log_id) DO NOTHING
            RETURNING id, created_at
            """,
            (r.id, log_id, ip, r.severity),
        ).fetchone()
        if not created:
            logger.info("duplicate skipped log=%s rule='%s'", log_id, r.name)
            continue

        logger.info("ALERT id=%s log=%s ip=%s rule='%s' severity=%s",
                    created[0], log_id, ip, r.name, r.severity)
        event = {
            "type": "alert",
            "id": created[0],
            "rule_id": r.id,
            "rule": r.name,
            "log_id": log_id,
            "ip": ip,
            "severity": r.severity,
            "status": "open",
            "created_at": created[1].isoformat(),
            "message": message[:500],
        }
        try:
            rds.publish(ALERT_CHANNEL, json.dumps(event))
        except redis.RedisError as e:
            logger.warning("Could not publish alert %s: %s", created[0], e)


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
                        continue
                    _, log_id = item
                    process(conn, rds, rules, int(log_id))
        except (psycopg.Error, redis.RedisError) as e:
            logger.error("Connection problem: %s. Retry in 3s", e)
            time.sleep(3)


if __name__ == "__main__":
    main()