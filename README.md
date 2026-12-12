# SIEM mini

A log collection, attack detection, and real-time alerting system that runs entirely locally with Docker Compose. No external services required.

Logs flow through an asynchronous pipeline: **ingest-api → Redis queue → rule-engine → Postgres → dashboard (WebSocket)**.

![Realtime demo](docs/demo.gif)

## Architecture

```mermaid
flowchart LR
    S[Log sources<br/>nginx / ssh / app] -->|HTTP POST /ingest| I[ingest-api]
    I -->|write raw_logs| P[(Postgres)]
    I -->|LPUSH id| Q[(Redis queue)]
    Q -->|BRPOP| R[rule-engine]
    R -->|read logs, write alerts| P
    R -->|PUBLISH alerts:new| Q
    Q -->|SUBSCRIBE| W[web]
    W -->|WebSocket| D[Dashboard]
    D -->|REST + JWT| W
    W --> P
```

| Service | Role |
|---|---|
| `ingest-api` | Receives logs, validates them, writes `raw_logs`, pushes ids to the queue |
| `rule-engine` | Worker pulls ids from the queue, runs rules (regex and sliding-window thresholds), generates alerts |
| `web` | JWT login, rule CRUD, alert/log viewing, alert status changes, realtime WebSocket, serves the dashboard |
| `postgres` | Stores `users`, `sources`, `raw_logs`, `rules`, `alerts` |
| `redis` | Ingest ↔ engine queue, threshold counters, alert pub/sub |

## Quick start

```bash
git clone https://github.com/Sirr203/siem-mini && cd siem-mini
./tools/setup.sh
```

The schema and sample data are applied automatically when Postgres first initializes. 

- Dashboard: http://localhost:8001
- Ingest API: http://localhost:8000/docs

Dev account: `admin@siem.local` / `admin123` (used by the tests). Before exposing the app publicly, run:
`./tools/set_admin_password.sh '<new-password-12+-chars>'`

Send simulated attack logs:
```bash
python tools/simulate.py --rounds 3
```

**Troubleshooting:** if Postgres fails with `Permission denied` on an init script, run `chmod 755 db && chmod 644 db/*.sql` and recreate the volume with `docker compose down -v`.

## Sample rules

| Rule | Condition | Severity |
|---|---|---|
| Path traversal | log contains `../` | CRITICAL |
| SQL injection | log contains `union select` | CRITICAL |
| Login failed | 10 failed attempts / 1 IP / 5 minutes | HIGH |
| 404 burst | 15 404s / 1 IP / 60 seconds | MEDIUM |

Rules can be created, updated, and deleted via `POST/PUT/DELETE /rules` (admin only). The worker reloads rules every 10 seconds, so no restart is needed.

## Notable design decisions

- **Asynchronous:** ingest only writes to the DB, pushes the id to the queue, and responds immediately. Analysis happens in the worker.
- **Write DB first, publish later:** ids are pushed to the queue only after the transaction commits, so the worker never encounters an id that does not exist yet. Alerts are also written to the DB before being published over WebSocket, so the dashboard can catch up after reconnecting.
- **Idempotent:** the `UNIQUE (rule_id, log_id)` constraint on `alerts` ensures that reprocessing the same log does not create duplicate alerts.
- **Threshold-based rules:** a Redis sorted set provides a sliding window for each (rule, IP) pair, and alerts fire only once per window to avoid spam.
- **Security:** bcrypt passwords, identical login error messages for wrong email and wrong password, admin/viewer authorization (401 and 403 kept separate), rule regex validated before saving, parameterized queries, dashboard uses only `textContent` (logs are controlled by attackers), WebSocket token sent in the first message instead of in the URL.

## Testing

- Unit tests for rule matching: `cd rule-engine && pytest`
- Integration tests exercise the full pipeline (send logs, wait for alerts, check auth, authorization, WebSocket):
  ```bash
  cd tests/integration && pytest -v
  ```
  There are currently 64 tests.

## Load test

```bash
python tools/loadtest.py -n 10000 -w 20
```

Environment: GitHub Codespaces, 2-core, running all 5 services and the log-sending script at the same time.

| Metric | Result |
|---|---|
| Logs sent / successful | 10,000 / 10,000 (0 errors) |
| Ingest throughput | ~309 logs/second |
| Ingest latency | p50 59ms, p95 104ms, p99 154ms |
| Queue | worker keeps up, no queue backlog |


These measurements were taken on a low-spec machine and are for reference only.

### Log search

Query `message ILIKE '%keyword%'` on 500,000 logs:

| | Plan | Time |
|---|---|---|
| No index | Parallel Seq Scan | 390 ms |
| GIN trigram (`pg_trgm`) | Bitmap Index Scan | 0.2 ms |

Trade-off: ingest throughput dropped from ~309 to ~268 logs/second because the index must be updated on every insert (approximate, the two runs used different sample sizes). Keywords shorter than 3 characters still scan the whole table.

## Known limitations

- The WebSocket token is only checked at connection time; an open connection stays alive after the token expires.
- The Redis queue is not persistent: if Redis is recreated, unprocessed ids are lost (the logs remain in Postgres).
- Complex regexes can run slowly (ReDoS). Only admins can create rules.
- Search keywords shorter than 3 characters cannot use the trigram index.
- The default password is for development only.
