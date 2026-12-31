"""Repeated connection attempts from an EXTERNAL source to sensitive remote-access and database services (SSH, RDP, MySQL, PostgreSQL, ClickHouse and similar).

What the telemetry can and cannot say: firewall traffic logs record CONNECTIONS (allowed or denied) and their sizes. They do not record whether a login succeeded or failed,
so this detector reports repeated attempts to REACH a service, never failed or successful authentication, and never a successful brute force. A burst of allowed sessions with
tiny payloads to one service from one source is a classic pattern for credential guessing, but the same shape comes from vulnerability scanners and uptime monitors: it is a
lead for an analyst. Authentication outcomes need SSH/RDP/application logs, which are not ingested (docs/DETECTION_COVERAGE.md). Only inbound (external -> internal) traffic is
considered here: administrators connecting from inside are normal, and new internal peer relationships are covered by the lateral-movement rule."""
from __future__ import annotations
from .findings import Finding

SERVICES = {22: 'SSH', 23: 'Telnet', 445: 'SMB', 1433: 'Microsoft SQL Server', 1521: 'Oracle', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 5985: 'WinRM', 5986: 'WinRM (TLS)',
            6379: 'Redis', 8123: 'ClickHouse (HTTP)', 9000: 'ClickHouse (native)', 27017: 'MongoDB'}
PORTS_SQL = ', '.join(str(p) for p in SERVICES)
RULE_ID, CATEGORY, VERSION = 'sensitive_service_attempts', 'repeated_service_access_attempts', '2026.10.3'

CANDIDATES_SQL = """
SELECT src_ip, {asset_sql} AS asset, dst_port, toUInt32(toStartOfInterval(event_time, INTERVAL {ws} SECOND)) AS w, count() AS sessions, countIf(action = 'allow') AS allowed,
       countIf(action != 'allow') AS blocked, uniqExact(src_port) AS src_ports, sum(bytes) AS bytes, toUInt32(min(event_time)) AS first_ts, toUInt32(max(event_time)) AS last_ts
FROM `{db}`.`{table}`
WHERE event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}} AND dst_port IN ({ports}) AND {direction_sql} = 'inbound'
GROUP BY src_ip, asset, dst_port, w HAVING sessions >= {{min_sessions:UInt32}}
ORDER BY sessions DESC LIMIT {{limit:UInt32}}
"""


def sql(db, table, direction_sql, asset_sql, ws):
    return CANDIDATES_SQL.format(db=db, table=table, direction_sql=direction_sql, asset_sql=asset_sql, ws=int(ws), ports=PORTS_SQL)


def analyse(rows, cfg, window_sec):
    c = cfg.rules[RULE_ID]
    out = []
    for r in rows:
        n, port = int(r['sessions']), int(r['dst_port'])
        svc = SERVICES.get(port, f'port {port}')
        allowed, blocked = int(r['allowed']), int(r['blocked'])
        out.append(Finding('rule', CATEGORY, 'inbound', 'src', r['src_ip'], int(r['w']), window_sec, src_ip=r['src_ip'], dst_ip=r['asset'], asset=r['asset'], rule_id=RULE_ID, rule_version=VERSION,
                           rule_strength=max(0.0, min(1.0, n / (8 * c['min_sessions']))) * 0.8, baseline_checked=False,
                           first_ts=int(r['first_ts']), last_ts=int(r['last_ts']), obs_count=n,
                           observed={'sessions': n, 'allowed': allowed, 'denied_or_dropped': blocked, 'dst_port': port, 'service': svc, 'source_ports': int(r['src_ports']), 'bytes': int(r['bytes'])},
                           evidence=[f"{n} connection attempts from this external source to {svc} (port {port}) on {r['asset']} within {window_sec // 60} minutes ({allowed} allowed by the firewall, {blocked} denied or dropped); "
                                     f"rule threshold {c['min_sessions']}. Firewall traffic logs record connections, not login results: this shows repeated attempts to reach the service, not failed or successful authentication"]))
    return out
