# High-level architecture

```mermaid
flowchart LR
  FW[Firewall logs<br/>Palo Alto format] -->|file or syslog| SH[collector<br/>firewall_to_kafka.py]
  SH --> K[(Kafka)]
  K -->|ClickHouse Kafka engine| CH[(ClickHouse<br/>traffic, threat, system, config)]
  CH --> ML[ML scorer<br/>rules and anomaly models]
  ML --> CH
  CH --> API[NDR API<br/>TypeScript on Node]
  API <--> PG[(PostgreSQL<br/>users, cases, settings)]
  API --> UI[React console]
  CH --> NW[notification worker] --> OUT[Slack, email, webhook]
  PG --> AIW[AI worker] -. optional .-> O[Ollama]
  API -. optional .-> TI[AbuseIPDB and IOC lists]
```

Traffic is analysed from **firewall logs**. There is no packet capture or payload inspection.
