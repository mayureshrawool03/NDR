# Components

| Component | Path | Responsibility |
|---|---|---|
| Log shipper | `collector/` | Tails files or receives UDP syslog, publishes to Kafka |
| Database DDL | `database/` | System and configuration log tables (traffic and threat tables are not included) |
| ML service | `ml/app/` | Features, baselines, rules, beacon and campaign detection, training |
| API | `backend/server/` | Queries, authentication, incidents, threat intelligence, reports |
| Workers | `backend/server/notify`, `backend/server/ai` | Alert delivery and AI analysis |
| Console | `frontend/` | React analyst interface |
