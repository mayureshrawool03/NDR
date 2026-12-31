# Changelog

## Unreleased
- Combined the separate backend, frontend, ML and manifest folders into one layout.
- Removed internal data, hostnames, hardcoded credentials and a private SSH key.
- Added Dockerfiles that build from local source.
- Fixed the frontend containerPort (80 to 8080), a type error in the threat-intel scan and a missing type dependency.
- Removed an unused, broken password-policy module.
- Upgraded react-router, Vite and ECharts to clear npm advisories.
- Added architecture documentation, community files and GitHub Actions.
