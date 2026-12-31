# Portfolio walkthrough

This guide is for a technical reviewer evaluating the NDR repository. It is deliberately written around the implementation and its current boundaries rather than unverified product claims.

## 90-second project introduction

> NDR is a network security analytics and investigation project built around supported firewall telemetry. A collector forwards traffic, threat, system and configuration records into a Kafka-backed pipeline. ClickHouse provides the analytical event store, a Python service scores activity, and a TypeScript API exposes investigation data to a React analyst console. The project focuses on helping an analyst understand patterns and evidence in firewall logs. It is not a packet-capture sensor and it does not automatically block traffic.

## Suggested live walkthrough

Use a local or isolated test environment populated only with synthetic events. Do not expose production hostnames, customer addresses, credentials, internal screenshots or real security events.

| Stage | Show | Explain |
|---|---|---|
| 1. Source | A synthetic firewall log record | Which fields are parsed and what source formats are supported |
| 2. Collection | Collector code and its configuration | File-tail / UDP syslog input and forwarding behaviour |
| 3. Streaming | Kafka topic and message envelope | How ingestion is decoupled from analytical storage |
| 4. Analytics | ClickHouse tables / queries available in the test environment | Which event fields are retained and how data is queried |
| 5. Scoring | Python scoring code and a test/example | How rules, baselines or models contribute to a finding |
| 6. API | A relevant /api/v4/ route | How detections and investigation context are served |
| 7. Console | A real screen from the running application | How an analyst reviews evidence, timeline and recommendations |
| 8. Engineering | GitHub Actions workflow and security documentation | How changes are checked and where the trust boundaries are |

Do not claim a stage is operational in a live demo unless you have run it end-to-end in the environment being shown. The repository currently lacks a complete Compose environment and some required ClickHouse schema / migration assets, so an evaluator may need those dependencies supplied separately.

## Questions a reviewer may ask

### What does this detect?

The codebase includes tunable rules, anomaly models, per-asset baselines, beacon / campaign detection and an optional supervised classifier. Be prepared to open the relevant implementation and explain its inputs, thresholds, output fields, validation and known false-positive modes. Avoid quoting accuracy, recall or detection-rate figures unless you have a reproducible evaluation dataset and methodology.

### Is this packet-level NDR?

No. The current input boundary is supported firewall telemetry. Packet capture, deep packet inspection and NetFlow/IPFIX ingestion are not implemented.

### Does it contain automated response?

No. It provides analyst investigation context and notification workflows. It does not automatically modify firewall policy or block hosts.

### What happens when the telemetry pipeline fails?

Explain the collector, Kafka, ClickHouse and worker failure behaviour from the code and the [failure-handling notes](architecture/failure-handling.md). Distinguish implemented retries / dead-letter handling from operational recovery procedures that still need validation.

### How is it secured?

Discuss input validation, parameterised database queries, authentication and authorisation, secret injection, external enrichment boundaries and CI scanning. The [security boundaries](architecture/security-boundaries.md) document notes that the login rate limiter is in-process, which constrains horizontal scaling. Also explain that historical credentials or keys require revocation at their issuer even after removal from Git.

### What would you build next?

A defensible next sequence is:
1. Versioned ClickHouse schemas, Kafka engine definitions and ML migrations.
2. A reproducible Compose-based synthetic-data environment.
3. Python ML unit and evaluation tests with documented datasets and metrics.
4. OpenAPI documentation and API contract tests.
5. Kubernetes hardening and deployment validation.
6. End-to-end pipeline tests and a redacted, reproducible demo recording.

## Evidence checklist before sharing with recruiters

- [ ] Run `make test` and record the actual result.
- [ ] Build all images with `make images` and record the actual result.
- [ ] Review the latest GitHub Actions run; do not imply CI passes if it is failing or has not run.
- [ ] Revoke any historical webhook, password, token or SSH key that was ever real.
- [ ] Review the complete Git history and repository security alerts for exposed credentials.
- [ ] Run the application with synthetic data and capture genuine screenshots.
- [ ] Ensure screenshots and logs contain no private IP inventory, hostnames, usernames, tokens or customer data.
- [ ] Confirm ownership and add a suitable open-source license only if you have the right to license all included code and assets.

## How to describe the project on a CV

Use only claims you can demonstrate. A safe starting point:

> Built a firewall-telemetry security analytics project using TypeScript, React, Python, Kafka, ClickHouse and PostgreSQL. Implemented a pipeline-oriented architecture for ingesting supported firewall logs, scoring activity with rule-based and anomaly techniques, and presenting investigation context through a web console. Added container build definitions, Kubernetes deployment manifests and CI security checks.

Tailor the wording after validating the end-to-end deployment and tests. Do not add scale, accuracy, production usage or incident-reduction metrics without evidence.
