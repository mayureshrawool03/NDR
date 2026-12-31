# Audit: NDR

## Current implementation
TypeScript API, React console, Python ML service and a log shipper over Kafka, ClickHouse and PostgreSQL.

## Strengths
- Careful wording about what telemetry can prove
- Parameterised queries and identifier validation
- Separate database identities for ML
- Good backend unit coverage

## Technical weaknesses
- Log table definitions and ML migrations are absent
- ML service has no tests here
- No Compose environment
- Cross-language direction-SQL golden test is skipped because the golden file is absent

## Missing features
- Packet or flow-record sources
- Automated containment
- OpenAPI specification

## Security concerns
- **Credentials were hardcoded in the original Secret manifest; rotate every one of them**
- **A private SSH key was stored in the ML build folder and copied into the image; revoke and replace it, and delete images that contain it**
- Original manifests lack complete pod security contexts

## Recommended improvements
- Add schema and migrations
- Harden pod security contexts
- Use an external secret manager
- Add ML tests
