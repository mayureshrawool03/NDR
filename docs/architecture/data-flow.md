# Data flow

```mermaid
sequenceDiagram
  participant F as Firewall
  participant S as Shipper
  participant K as Kafka
  participant C as ClickHouse
  participant M as ML scorer
  participant N as Notifier
  F->>S: log lines
  S->>K: JSON envelope with raw record
  K->>C: ingested by Kafka engine tables
  M->>C: read new rows, write detections
  N->>C: read incidents
  N->>N: de-duplicate, queue in outbox, deliver
```

Malformed system and configuration records go to a `-dlq` topic with the error and raw line.
