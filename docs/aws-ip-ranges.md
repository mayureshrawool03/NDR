# AWS address context (Source → Destination > "AWS addresses")

Every source and destination IP in the selected network events is checked against the official AWS public ranges
(`https://ip-ranges.amazonaws.com/ip-ranges.json`). Code: `ndr-backend/server/aws/` (`ranges.ts` index and lookup, `feed.ts` refresh and cache, `panel.ts` panel, CSV, log).

## What the result means
| Result label | Meaning |
|---|---|
| **AWS address** | The address is inside a published AWS range. It says where the address is hosted. AWS hosts benign and abusive services alike, so it says nothing about whether the traffic is genuine. |
| **Not found in current AWS ranges** | Not in the feed version used. This does **not** mean the address is safe. |
| Private address / Reserved or special-use address | Never checked against AWS public ranges. Counted and listed in their own views, not mixed with AWS matches. |
| Invalid IP address | Not a valid IPv4/IPv6 address (bad octets, ports, CIDRs, zone IDs, text). Listed in its own view. |
| AWS range data unavailable (not checked) | No feed loaded (first start offline, or `NDR_AWS_RANGES=off`). Never reported as "not found". |

**Nothing is allowlisted, blocked, suppressed or re-scored because of an AWS match.** No alerting, enforcement or notification code reads this data. Use it as context next to the behaviour in the alert and the expected business purpose.

## What each row shows
Matching range (most specific), service (plus every other service listing the address; `AMAZON` is a superset and listed last), region, network border group (`not published` when AWS gives none),
latest event time, direction, protocol and port (plus the most frequent protocols/ports), hostname, "Why NDR flagged it", event count, and the **feed createDate, syncToken and lookup time** used for that row.
IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is checked as IPv4 and marked.

- **Why NDR flagged it**: the strongest open or past alert in the time range that has this address as source or destination (category, severity, status, first evidence line). With no alert it says so: the address is listed because it appears in events, not because it was flagged. Needs `alerts.view`; without it the text says it is hidden.
- **Hostname**: only from an alert that recorded one. **TLS SNI is not collected** by the firewall log feed and is shown as "not collected". It is never guessed from DNS.
- The latest event is the most recent event for that address and role in the selection; direction uses the same zone/CIDR policy as the rest of NDR (`NDR_EXTERNAL_ZONES`, `NDR_ML_INTERNAL_CIDRS`).

## Alert notifications
When an alert is detected, the public source and destination addresses are checked against the feed already in memory (no network or database wait, so an alert is never delayed; a failure leaves the alert unchanged).
The result travels with the alert as `summary.aws` and the notification payload, and appears as **AWS address context** in the Slack incident message, the plain-text/email/webhook text, and the Teams facts, with range, service, region, border group and the feed createDate (marked STALE when applicable). The incident API returns it as `aws`.
- Only public addresses are listed; private, reserved and invalid ones are omitted. With no feed the line says the address was not checked.
- It is printed beside the risk and is **not** an input to the calculated risk, routing severity, escalation or suppression (the risk explanation lists it under "not included").
- The context is captured at detection time; escalations and AI follow-ups reuse it, so the createDate shown is the one used then. Each lookup is also written to `aws_lookup_log` (context `alert`).
- Alerts queued before this change, or with no public address, render exactly as before.

## AWS traffic (Source → Destination > "AWS and Non-AWS traffic")
Flows in the selected time range with AWS membership checked on **both** endpoints (code: `server/aws/traffic.ts`).

| Direction filter | Meaning |
|---|---|
| To AWS IPs (default) | destination IP is in a current AWS range (includes flows whose source is also AWS) |
| From AWS IPs | source IP is in a current AWS range |
| AWS source and destination | both are |
| Neither endpoint is AWS | neither is. Without feed data this is empty unless both addresses are private/reserved: unknown is never reported as "neither" |

**Firewall ingress source** (separate filter; AWS IPs / Non-AWS IPs / Either / Unknown): applies only to flows that are *inbound by the flow records* (zones, then address ranges) **and** whose destination is a server in the Server Inventory (published or translated address). Any other flow reads **"Ingress path unknown"**: nothing is assumed to have reached a firewall or server without that evidence. "Unknown" source = private, reserved, invalid, or AWS data unavailable.

Port filter: one destination port or a comma-separated list (up to 10), applied in the database so counts and CSV honour it; invalid input is rejected with a message. Available in both the AWS and Non-AWS views.

Search: source/destination IP, partial IP, or CIDR is matched in ClickHouse on either endpoint; service, region, matched range, hostname and asset are matched on the result. Private, reserved and invalid addresses are labelled separately. The time range, direction filter, ingress filter and search apply together; CSV export (`POST /api/v4/flows/export`, `format: "awstraffic"`) uses the same selection and includes feed createDate/syncToken and lookup time. Limits: `NDR_AWS_TRAFFIC_MAX_FLOWS` (default 10,000 flows shown on screen) and `NDR_AWS_TRAFFIC_EXPORT_MAX_FLOWS` (default 5,000,000: the CSV export streams, classifying and writing each flow as it arrives with the same filters, so memory does not grow with the selection; rows are ordered by events; cells are quoted only when needed and there is no per-row boilerplate, about 280-400 bytes a row; `gzip: true` (the "Zipped" button) sends the same file as `.csv.gz`, about 15-20 times smaller; and past the limit the download is aborted rather than truncated; `NDR_EXPORT_TIMEOUT_SEC`, default 300, bounds the query), 4,000 AWS addresses used for filtering. `NDR_AWS_PANEL=off` disables it. AWS ownership does not show a request is genuine or authorised; nothing is allowed, blocked or suppressed.

## Non-AWS IP traffic (Source → Destination > "AWS and Non-AWS traffic" > "Non-AWS IP traffic")
Same backend as AWS traffic (`POST /api/v4/aws/traffic` with `nonaws`, CSV `format: "awstraffic"`). Three views, all keeping the time range and search:

| View | Rule |
|---|---|
| Inbound — non-AWS source | flow is **inbound by the flow records** (zones, then address ranges), the destination is a **configured asset** (Server Inventory, published or translated address), and the source is not in the AWS ranges |
| Outbound — non-AWS destination | flow is **outbound by the flow records**, the source is a **configured asset**, and the destination is not in the AWS ranges |
| Unknown | direction unknown; or inbound/outbound but the asset side is not a configured asset (or no inventory); or a public address when AWS data is unavailable. Never counted in the other two |

Each row shows whether the non-AWS address is public, private, reserved or invalid. AWS endpoints and east-west flows are in none of the views. "Non-AWS" is not a verdict (malicious or safe); nothing is allowed, blocked or suppressed. The result count and CSV (view, endpoint, IP, IP class, configured asset, reason) are per view.

## Feed handling
- Fetched at start and every `NDR_AWS_RANGES_REFRESH_SEC` (6 h). A failed fetch is retried after 5 min. The last good copy is kept in `NDR_AWS_RANGES_CACHE_DIR` for warm restarts (re-validated on load).
- A new feed replaces the old one only if it parses, has thousands of prefixes, has under 1 % malformed entries, and its `createDate` is not older than the one in use. Otherwise the old feed keeps answering and the error is shown.
- **Stale**: not confirmed for `NDR_AWS_RANGES_STALE_SEC` (48 h). Matches still show, flagged "stale", and the banner warns that recent AWS ranges may read as "Not found". Staleness counts from the last successful check, not from `createDate`.
- The backend needs outbound HTTPS to `ip-ranges.amazonaws.com`. Settings: `NDR_AWS_RANGES=off`, `NDR_AWS_RANGES_URL` (https only), `NDR_AWS_RANGES_TIMEOUT_SEC`, `NDR_AWS_LOOKUP_LOG_DAYS` (log retention, default 90).

## Search, export, audit
- Panel search covers IP, range, service, region, border group, hostname and alert text; filters: result view, source/destination, direction, with/without alert.
- **AWS CSV** exports every row matching the time range, filters and search (rows, feed createDate/syncToken/stale flag, lookup time, reason, note). Needs `evidence.export` or `report.export`; each export is audit-logged (`DATA_EXPORTED`, kind `aws_addresses_csv`). Cells that start with `=`, `+`, `-`, `@` are neutralised.
- **Lookup log**: every result served (panel page, export, `POST /api/v4/aws/lookup`) is written to `aws_lookup_log` (IP, result, range, service, region, feed createDate and syncToken, stale flag, lookup time, context, user). Each new feed version is recorded once in `aws_feed_versions`. Logging failures never block an answer.

## API
`POST /api/v4/aws/addresses` (panel) · `POST /api/v4/aws/lookup` `{ips:[…]}` (≤ 500; invalid items answered per item) · `GET /api/v4/aws/feed` (status) · `POST /api/v4/aws/refresh` (`settings.edit`, once a minute) · `POST /api/v4/flows/export` with `format: "aws"`.

## Operating safely
- `NDR_AWS_PANEL=off` turns the panel, its export and `/aws/*` lookups off (HTTP 503) without touching alerts or any other page. `NDR_AWS_RANGES=off` stops the feed fetch (alert context then reads "not checked").
- One panel build runs at a time and its queries run one after another, so it uses one slot of the shared heavy-query pool. A request that arrives meanwhile waits its turn (the first build's cached results then answer it at once); only more than 8 queued requests get "try again" (HTTP 429). Query results are cached for 5 minutes.
- `NDR_AWS_MAX_ADDRESSES` (default 10,000; 1,000 to 50,000) bounds the addresses held per role.

## Limits
Per role, the 10,000 addresses (`NDR_AWS_MAX_ADDRESSES`) with the most events are checked; beyond that the panel says it is incomplete and the export is refused. Private, reserved and invalid addresses are counted exactly in ClickHouse.
