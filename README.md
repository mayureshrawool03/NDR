![NDR](docs/assets/logo.svg)

# Network Detection & Response (NDR)

**A firewall-telemetry analytics and investigation platform for security operations.**

[![CI](https://github.com/mayureshrawool03/NDR/actions/workflows/ci.yml/badge.svg)](https://github.com/mayureshrawool03/NDR/actions/workflows/ci.yml)
![Node.js](https://img.shields.io/badge/Node.js-24-339933?logo=node.js&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-5.x-3178C6?logo=typescript&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![ClickHouse](https://img.shields.io/badge/Analytics-ClickHouse-FFCC01)
![Kafka](https://img.shields.io/badge/Streaming-Apache%20Kafka-231F20?logo=apachekafka&logoColor=white)
![Kubernetes](https://img.shields.io/badge/Deploy-Kubernetes-326CE5?logo=kubernetes&logoColor=white)

NDR turns supported firewall traffic, threat, system and configuration logs into searchable security telemetry, detection findings and analyst investigation context. It combines a log-ingestion pipeline, a TypeScript API, a React analyst console and a Python scoring service.

> **Project status:** Portfolio / engineering evaluation project. The repository documents known integration and deployment gaps. It is not presented as a production-ready NDR appliance. See [current limitations](#known-limitations) before evaluating or deploying it.

## At a glance

| | |
|---|---|
| **Problem** | Firewall events are high-volume and fragmented; meaningful behaviour can be difficult to identify across separate log streams. |
| **Approach** | Stream supported firewall logs, persist analytical telemetry, score activity, and present findings for analyst review. |
| **Analyst value** | Detection context, asset and traffic visibility, investigation views, threat-intelligence enrichment and notification workflows. |
| **Primary technologies** | TypeScript, React, Python, Kafka, ClickHouse, PostgreSQL and Kubernetes manifests. |
| **Response model** | Analyst-led. The console does not automatically change firewall policy or block traffic. |

## Capabilities in the codebase

| Area | Current implementation |
|---|---|
| Telemetry ingestion | Palo Alto-style traffic, threat, system and configuration logs through file-tail or UDP syslog collection |
| Streaming and storage | Kafka pipeline and ClickHouse-backed analytical data path |
| Detection | Tunable rules, anomaly models, per-asset baselines, beacon/campaign detection and an optional supervised classifier |
| Investigation | Incident views with timeline, confidence and recommendations; global search and MITRE ATT&CK mapping |
| Network visibility | Traffic by direction and zone, east-west views, asset inventory and country visualisation |
| Threat intelligence | IOC management and hunting, AbuseIPDB enrichment and AWS address-range data |
| Notifications and exports | Slack, email and webhook delivery; CSV and PDF exports |
| Application | TypeScript REST API and React console |
| ML service | Python scoring service using scikit-learn |
| Delivery | Dockerfiles, Kubernetes manifests and GitHub Actions CI |

**Scope boundary:** This project currently analyses firewall telemetry. It does not implement packet capture, deep packet inspection, NetFlow/IPFIX ingestion or automated containment.

## Architecture

```mermaid
flowchart LR
  FW["Firewall logs<br/>traffic / threat / system / config"] --> COL["Log collector<br/>file tail / UDP syslog"]
  COL --> K[("Kafka")]
  K --> CH[("ClickHouse")]
  CH --> ML["Python scoring service<br/>rules + anomaly models"]
  ML --> CH
  CH --> API["TypeScript API"]
  API <--> PG[("PostgreSQL")]
  API --> UI["React analyst console"]
  CH --> NW["Notification worker"]
  NW --> EXT["Slack / email / webhook"]
  API -. optional enrichment .-> TI["IOC feeds / AbuseIPDB / AWS ranges"]
  API -. optional .-> AI["AI worker / local Ollama"]
```

The diagram represents the intended component flow described by the repository. External enrichment and AI integrations are optional and depend on configuration.

- [Architecture overview](docs/architecture/README.md)
- [Data flow](docs/architecture/data-flow.md)
- [Component responsibilities](docs/architecture/components.md)
- [Authentication and authorization](docs/architecture/authentication-authorization.md)
- [Security boundaries](docs/architecture/security-boundaries.md)
- [Failure handling](docs/architecture/failure-handling.md)
- [Deployment notes](docs/architecture/deployment.md)

## Technology choices

| Component | Technology | Responsibility |
|---|---|---|
| API | TypeScript / Node.js 24 | REST endpoints and application workflows |
| Analyst UI | React 18, Vite, ECharts | Investigation and telemetry visualisation |
| Scoring | Python 3.12, scikit-learn | Rules and statistical / ML scoring |
| Event transport | Apache Kafka | Decoupled telemetry ingestion |
| Analytics store | ClickHouse | High-volume event analytics |
| Application database | PostgreSQL | Users, cases and settings |
| Deployment | Docker, Kubernetes | Container packaging and deployment manifests |
| CI | GitHub Actions | Type checks, tests, dependency and image/security checks |

## Repository layout

```text
.
├── backend/       # TypeScript API, workers and backend tests
├── frontend/      # React analyst console
├── collector/     # Firewall log collection and forwarding
├── ml/            # Python scoring service
├── database/      # Database-related assets
├── deployments/   # Kubernetes manifests
├── docker/        # Backend, frontend and ML Dockerfiles
├── docs/          # Architecture, audit and operational documentation
└── .github/       # CI workflows and repository automation
```

## Run checks locally

### Prerequisites

- Node.js 24 (backend package declares Node.js >=22.18)
- Python 3.12
- npm
- Docker, if building container images
- ClickHouse, PostgreSQL and Kafka for an end-to-end environment

### Install dependencies

```bash
make install
python3 -m pip install -r ml/requirements.txt confluent-kafka
```

### Run repository checks

```bash
make test
```

The Makefile runs backend type checking and tests, builds the frontend, and performs Python bytecode compilation for the ML and collector packages. Database integration tests require live services and are not part of the default test command.

### Build container images

Run from the repository root:

```bash
make images
```

This builds the backend, frontend and ML images. Image build success should be verified in the target environment before deployment.

## Configuration and deployment

1. Copy the example configuration: `cp .env.example .env`.
2. Set the required database connection and initial administrator values in your local environment.
3. Supply Kafka topics, ClickHouse tables/engine configuration and database migrations required by your environment.
4. Use a secret manager or Kubernetes Secret injection for credentials. Do not commit populated `.env` files or real credentials.
5. Review and customise the manifests under `deployments/kubernetes/` before applying them.

The repository currently does **not** include a complete Compose environment or all ClickHouse traffic/threat table definitions and ML migrations. Kubernetes manifests require environment-specific image, storage and secret configuration.

## Security engineering

Security is treated as an explicit design concern:

- Firewall log fields are untrusted input; backend query paths use parameter binding and identifier validation.
- External AI use is controlled through the `AI_ALLOW_EXTERNAL` setting; the documented default is a local model.
- AbuseIPDB enrichment can be disabled; enabling it sends queried IP addresses to a third party.
- The console is analyst-led and does not modify firewall configuration.
- CI includes secret scanning and dependency / container checks.
- Configuration examples use placeholders; real secrets and production logs must stay out of Git.

Read [SECURITY.md](SECURITY.md), [security boundaries](docs/architecture/security-boundaries.md) and the [technical audit](docs/AUDIT.md). Historical credentials or keys must be revoked at their issuing systems; deleting a value from the current tree does not revoke it.

## Known limitations and next engineering milestones

These are intentionally visible rather than hidden:

- Full ClickHouse log schemas / Kafka engine definitions and ML migrations are not yet included.
- No ready-to-run Docker Compose stack with synthetic telemetry is included.
- Python ML service unit tests are not yet present.
- Some database integration tests require external services.
- The cross-language direction-SQL golden test is skipped while its golden fixture is absent.
- There is no OpenAPI specification.
- Packet capture, deep packet inspection, flow-record sources and automated containment are outside the current implementation.

See [docs/AUDIT.md](docs/AUDIT.md) for the current assessment and [CHANGELOG.md](CHANGELOG.md) for repository changes.

## Demonstration guidance

A meaningful portfolio walkthrough should show the actual application running with **synthetic, non-sensitive telemetry**:

1. Explain the supported firewall-log source and collector path.
2. Trace a sample event through Kafka and ClickHouse.
3. Show how the scoring service creates a finding and what evidence is retained.
4. Walk through the incident / investigation context in the console.
5. Explain what the system can and cannot infer from firewall logs.
6. Show the CI workflow and security boundaries.

No application screenshots are published yet. Add only genuine captures from a running build; do not use mockups as evidence of implemented functionality. See [screenshot capture guidance](docs/screenshots.md).

## Documentation

- [Architecture documentation](docs/architecture/README.md)
- [Technical audit](docs/AUDIT.md)
- [Portfolio walkthrough for reviewers](docs/portfolio-walkthrough.md)
- [Destination enrichment](docs/destination-enrichment.md)
- [AWS IP ranges](docs/aws-ip-ranges.md)
- [Screenshot capture guidance](docs/screenshots.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## License

No license has been selected. Unless and until a license is added by the project owner, all rights are reserved; do not assume permission to reuse or redistribute this code.
