# Security boundaries

- Firewall log content is untrusted input; queries use bound parameters and validated identifiers.
- The console never changes firewall configuration.
- Sending data to an external AI endpoint requires `AI_ALLOW_EXTERNAL`; the default is a local model.
- AbuseIPDB lookups send IP addresses to a third party and can be disabled.
- The login rate limiter is in-process, so the backend runs as one replica.
