# Deployment

```mermaid
flowchart TB
  subgraph ns[Kubernetes namespace ndr]
    FE[frontend nginx :8080] --> BE[backend :8787]
    BE --> PG[(PostgreSQL)]
    NW[notifier] --> PG
    AW[AI worker] --> OL[Ollama]
    ML[scorer and CronJobs] --> PV[(model volume)]
  end
  BE --> CH[(external ClickHouse)]
  ML --> CH
```
