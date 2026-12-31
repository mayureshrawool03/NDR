![NDR](docs/assets/logo.svg)

# NDR

![TypeScript](https://img.shields.io/badge/TypeScript--Node%2024-blue) ![React](https://img.shields.io/badge/React--18-61dafb) ![Python](https://img.shields.io/badge/Python--3.12-blue) ![ClickHouse](https://img.shields.io/badge/ClickHouse-yellow) ![Kubernetes](https://img.shields.io/badge/Kubernetes--manifests-326ce5)

A Network Detection and Response console built on firewall telemetry: it ingests traffic and threat logs into ClickHouse, scores them with rules and machine-learning baselines, and gives analysts incidents, investigation views and notifications.

**Contents:** [Problem](#problem) · [Why this project](#why-this-project) · [Capabilities](#capabilities) · [Architecture](#architecture) · [Technology stack](#technology-stack) · [How it works](#how-it-works) · [Installation](#installation) · [Configuration](#configuration) · [Local development](#local-development) · [Docker deployment](#docker-deployment) · [Kubernetes deployment](#kubernetes-deployment) · [API](#api) · [Security](#security) · [Testing](#testing) · [Troubleshooting](#troubleshooting) · [Roadmap](#roadmap) · [Documentation](#documentation) · [Screenshots](#screenshots) · [Contributing](#contributing) · [License](#license)

## Problem

Firewalls produce far more events than a team can read. Blocked and allowed sessions, threat signatures and configuration changes sit in separate log streams, and the important patterns (scans, beaconing, unusual outbound transfers) only appear across many of them.

## Why this project

To turn perimeter and segmentation logs into a small number of explained incidents, and to be explicit about what the telemetry cannot prove, for example whether an exploitation attempt succeeded.

## Capabilities

| Area | Implemented |
|---|---|
| Sources | Palo Alto style traffic, threat, system and configuration logs (file tail or UDP syslog) |
| Detection | Tunable rules, anomaly models, per-asset baselines, beacon and campaign detection, optional supervised classifier |
| Visibility | Traffic by direction and zone, east-west views, asset inventory, country map |
| Investigation | Incidents with timeline, confidence and recommendations; global search; MITRE ATT&CK view |
| Threat intelligence | IOC management, hunting, AbuseIPDB enrichment, AWS address ranges |
| Delivery | Slack, email and webhook notifications; CSV and PDF exports |

**Not implemented:** packet capture, deep packet inspection, flow protocols such as NetFlow or IPFIX, automatic blocking.

## Architecture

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

More detail: [docs/architecture](docs/architecture/README.md).

## Technology stack

TypeScript (Node 24, no HTTP framework), React, Vite, ECharts, Python 3.12 with scikit-learn, ClickHouse, PostgreSQL, Kafka, optional Ollama, Kubernetes.

## How it works

The shipper publishes log lines to Kafka and ClickHouse ingests them. The ML scorer reads new rows and writes detections. The API groups and explains them for the console, and the notification worker delivers alerts. See [data flow](docs/architecture/data-flow.md).

## Installation

Requirements: Node 24, Python 3.12, and reachable ClickHouse and PostgreSQL instances.

```bash
(cd backend && npm ci)
(cd frontend && npm ci)
pip install -r ml/requirements.txt confluent-kafka
```

**Gap:** the `traffic_logs` and `threat_logs` table definitions, the Kafka engine settings and the ML database migrations are not part of this repository. You must supply them before the console shows data.

## Configuration

Copy [.env.example](.env.example) to `.env` and set ClickHouse, PostgreSQL and the initial administrator. Secrets must come from your secret store.

## Local development

```bash
cp .env.example .env && set -a && . ./.env && set +a
(cd backend && npm run migrate && npm run dev)   # API on 8787
(cd frontend && npm run dev)                     # Vite dev server
```

## Docker deployment

```bash
docker build -f docker/backend.Dockerfile  -t ndr-backend .
docker build -f docker/frontend.Dockerfile -t ndr-frontend .
docker build -f docker/ml.Dockerfile       -t ndr-ml .
```

There is no Compose file; the image builds have not yet been verified locally.

## Kubernetes deployment

Manifests are in `deployments/kubernetes/` and apply in numeric order. Replace every `CHANGE_ME` in `01-secret.yaml` (better, create the Secrets from a secret manager), the image registry and storage settings. Not validated on a live cluster after these changes.

## API

Versioned REST endpoints under `/api/v4/`, with `/api/v2/check` for connectivity. Handlers are in `backend/server/`. There is no OpenAPI specification yet.

## Security

See [security boundaries](docs/architecture/security-boundaries.md).

## Testing

`make test` runs type checks and unit tests for the backend and frontend and a syntax check of the ML package. `*.pg.test.ts` and `*.ch.test.ts` need live databases and are not run by default. The Python ML service has no unit tests in this repository.

## Troubleshooting

- "Cannot initialise the authentication database": check `PGHOST`, `PGUSER`, `PGPASSWORD`.
- `python -m app check` (from `ml/`) verifies ClickHouse connectivity and required columns.
- No data: confirm rows are arriving in ClickHouse.

## Roadmap

Planned, not implemented: full schema and migrations, a Compose environment with synthetic logs, ML tests, flow-record sources, OpenAPI.

## Documentation

[Architecture](docs/architecture/README.md) · [Audit](docs/AUDIT.md) · [Destination enrichment](docs/destination-enrichment.md) · [AWS ranges](docs/aws-ip-ranges.md)

## Screenshots

No screenshots are included yet. Only captures of this code running with synthetic data belong here; see [docs/screenshots.md](docs/screenshots.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

No license has been chosen yet, so no permission to copy, modify or redistribute is granted. A license will be added once code ownership is confirmed.
