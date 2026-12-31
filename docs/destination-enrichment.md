# Destination enrichment: server inventory and DNS

One code path, `ndr-backend/server/v4/flowInventory.ts` (`inventoryOf`) plus `joinRows` in `flowDnsPanel.ts`, names destinations for the
Source → Destination panel, its CSV, and the PDF report, so they cannot disagree.

## Fields (kept separate, never substituted for each other)
| Field | Source | Values |
|---|---|---|
| Server inventory name | Imported server inventory (same data as Assets > "Server (inventory)") | name, or empty |
| Mapping status | Exact address lookup in the inventory | `Matched`, `No server inventory match`, `Ambiguous` |
| DNS name (PTR) | Live reverse lookup, cached | Name found / No DNS name found / Lookup failed / Not looked up yet (pending) / DNS lookup unavailable |

Matching rules: exact address only; nothing inferred from nearby addresses or names. `Matched` only when the inventory names exactly one server.
A shared address (load balancer etc.) or a conflict is `Ambiguous`: no name is chosen and the candidates are listed.

## Maintaining the mapping
Inventory page > Import (CSV or JSON, merge or replace; requires `assets.manage`). CSV columns:
`name,hostname,environment,role,criticality,public_ip,private_ip,services,owner`. Put each server's addresses in `public_ip` / `private_ip`;
use the shared-address form for load balancers. To change a mapping, change the inventory, not the report. Cached for `INVENTORY_CACHE_SEC` (default 30).
Screenshots are not a data source in the application: transcribe them into an inventory import, then verify against the screenshot.

## Access
Inventory names need `assets.view` (same as the Assets page). Without it the panel says names are hidden, the CSV/PDF omit them and say so
(it does not report "no match"). Panel needs `network.connections.view`; exports need `evidence.export` or `report.export` and are audit-logged.

## Panel extras
Open alerts (open, unsuppressed `ml_alerts` for the address) and denied events per destination; "repeated denied" = at least 100 denied events from at least 2 sources (a lead, not proof).

## Environment variables
`NDR_REPORT_DNS=off` disables lookups (panel shows "DNS lookup unavailable"); `NDR_REPORT_DNS_INTERNAL_SERVERS` (comma list) internal resolvers for private addresses;
`INVENTORY_CACHE_SEC` inventory index cache. Other `NDR_REPORT_DNS_*` settings: see `v4/flowDns.ts`.
