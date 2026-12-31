# Authentication and authorization

```mermaid
sequenceDiagram
  participant U as Analyst
  participant A as API
  participant P as PostgreSQL
  U->>A: login id and password
  A->>P: verify hash, check lockout
  A-->>U: server-side session cookie
  U->>A: request
  A->>P: role permissions
  A-->>U: allowed data or 403
```

The API applies a password policy, account lockout and rate limiting. Role permissions are stored in PostgreSQL; a user can only grant permissions they hold. ClickHouse access from the console is read-only, with separate ML reader, writer and migrator identities.
