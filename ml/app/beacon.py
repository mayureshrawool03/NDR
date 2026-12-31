"""Periodic-connection indicator. Flows are logged when a session ENDS, so what is measured is the regularity of session-end times for one
(asset, destination, port): a low coefficient of variation of the gaps over a long enough span. Regular traffic is common and legitimate
(monitoring agents, NTP, update checks, keep-alives); this is a lead for an analyst, never proof of command-and-control. Known-benign
destinations are not excluded automatically; analyst feedback scoped to the pair is how that is recorded."""
from __future__ import annotations
from .findings import Finding
from .stats import cv, summarize

CANDIDATES_SQL = """
SELECT src_ip, dst_ip, dst_port, count() AS n, groupArray(toUInt32(event_time)) AS ts
FROM (SELECT src_ip, dst_ip, dst_port, event_time FROM `{db}`.`{table}`
      WHERE event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}} AND action = 'allow' AND {direction_sql} = 'outbound' ORDER BY event_time)
GROUP BY src_ip, dst_ip, dst_port HAVING n >= {{min_events:UInt32}} AND n <= 5000
ORDER BY n DESC LIMIT {{limit:UInt32}}
"""


def analyse(rows, cfg, window_sec):
    c = cfg.rules['beaconing']
    out = []
    for r in rows:
        ts = sorted(r['ts'])
        if ts[-1] - ts[0] < c['min_span_sec']:
            continue
        gaps = [b - a for a, b in zip(ts, ts[1:]) if b > a]
        if len(gaps) < c['min_events'] - 1:
            continue
        v = cv(gaps)
        if v is None or v > c['max_cv']:
            continue
        g = summarize(gaps)
        out.append(Finding('rule', 'periodic_connections', 'outbound', 'asset', r['src_ip'], ts[0] - ts[0] % window_sec, window_sec,
                           src_ip=r['src_ip'], dst_ip=r['dst_ip'], asset=r['src_ip'], rule_id='beaconing', rule_version='2026.10.1',
                           rule_strength=max(0.0, min(1.0, 1 - v / c['max_cv'])) * 0.6,
                           observed={'events': len(ts), 'median_gap_sec': g['median'], 'gap_cv': v, 'dst_port': r['dst_port'], 'span_sec': ts[-1] - ts[0]},
                           evidence=[f"{len(ts)} sessions from this asset to {r['dst_ip']}:{r['dst_port']} over {(ts[-1] - ts[0]) / 3600:.1f} h ended every {g['median']:.0f} s with low variation (CV {v:.2f}, threshold {c['max_cv']}). Periodic traffic is common and benign (agents, health checks); it is a lead, not proof of command and control"]))
    return out
