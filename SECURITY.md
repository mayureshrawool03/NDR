# Security policy

## Reporting a vulnerability
Report privately through GitHub: **Security > Report a vulnerability** on this repository. Do not open a public issue.
Include the affected component, steps to reproduce and the impact you expect.

## Supported versions
Only the default branch receives fixes. NDR is a portfolio and evaluation project and carries no production support.

## Handling secrets
Never commit credentials, keys, certificates or real log data. Configuration files here contain placeholders only.
CI runs secret scanning on every push.
