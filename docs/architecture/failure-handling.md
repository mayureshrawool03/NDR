# Failure handling

- Notifications use an outbox with retry and backoff.
- AI analysis is queued separately and has a circuit breaker; alerts do not depend on it.
- The ML scorer is incremental and resumes from a checkpoint; `backfill` and `replay` rebuild history.
- UDP syslog can lose data; tailing files is safer.
