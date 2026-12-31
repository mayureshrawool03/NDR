"""Firewall threat-event normalisation.

A Palo Alto THREAT record is a *signature match*, not proof that an exploit succeeded. This module keeps the original record where it is (threat_logs is never copied
or changed), derives a normalised row for analysis, and states what the firewall action means separately from the action itself.

Facts measured on the live data (docs/ML.md): every threat event joins to its traffic session on (serial_number, session_id, src_ip, dst_ip, dst_port), the traffic row
is written about 12 s later (p95 3 min), and the matched session's traffic action was `allow` in 100 % of cases: the rule allowed the session and threat prevention
then acted inside it (reset or alert). So "allowed" alone says little; the threat action and the bytes returned are the evidence that matters.
Data quality: a few rows carry shifted columns (the README documents it), so severity is validated and invalid rows are flagged, never repaired by guessing."""
from __future__ import annotations
import hashlib, re

VALID_SEVERITY = ('informational', 'low', 'medium', 'high', 'critical')
SEV_RANK = {s: i for i, s in enumerate(VALID_SEVERITY)}
_TRAILING_ID = re.compile(r'\s*\(\d+\)\s*$')
NO_NAT = ('', '0.0.0.0', '::')


def norm_name(name: str) -> str:
    return re.sub(r'\s+', ' ', _TRAILING_ID.sub('', name or '')).strip().lower()[:200]


def family(category: str, name: str) -> str:
    """Normalised attack family. Order matters: a command-injection signature is usually filed under code-execution, so the name is checked first."""
    n, c = (name or '').lower(), (category or '').lower()
    if 'command injection' in n:
        return 'command_injection'
    if 'remote code execution' in n or 'remote command execution' in n or c == 'code-execution':
        return 'rce'
    if c == 'sql-injection' or 'sql injection' in n:
        return 'sql_injection'
    if c == 'overflow' or 'buffer overflow' in n:
        return 'overflow'
    if c == 'info-leak':
        return 'info_leak'
    if c == 'dos' or 'denial of service' in n:
        return 'dos'
    if c == 'brute-force':
        return 'brute_force'
    if c == 'webshell':
        return 'webshell'
    if c in ('spyware', 'command-and-control'):
        return 'spyware'
    return 'other'


def interpretation(action: str) -> str:
    """What the firewall action means. It is shown next to, never instead of, the original action."""
    a = (action or '').lower()
    if a == 'alert':
        return 'detected_not_blocked'
    if a.startswith('reset'):
        return 'connection_reset'
    if a.startswith(('drop', 'block')):
        return 'dropped_or_blocked'
    return 'unknown'


INTERPRETATION_TEXT = {
    'detected_not_blocked': 'The signature matched and the firewall logged it without blocking, so the session continued. Whether the target was affected is not established by this log.',
    'connection_reset': 'The firewall reset the connection after the signature matched. Data may have reached the target before the reset; compromise is not established by this log.',
    'dropped_or_blocked': 'The firewall dropped or blocked the traffic. The payload did not reach the target through this session.',
    'unknown': 'The action is not one the engine interprets; treat the original action as authoritative.',
}


def event_id(serial: str, session_id: int, threat_id: int, sequence: int, event_time: int) -> str:
    return hashlib.sha256(f'{serial}|{session_id}|{threat_id}|{sequence}|{event_time}'.encode()).hexdigest()[:32]


def normalise(row: dict) -> dict:
    """threat_logs row (+ optional joined traffic columns) -> ndr_ml_threat_events row. Pure; used by tests and by the SQL-free path."""
    sev = (row.get('severity') or '').lower()
    ok = sev in SEV_RANK
    nat = row.get('nat_dst_ip') or ''
    t = int(row['event_time'])
    return {
        'event_id': event_id(row.get('serial_number', ''), int(row.get('session_id', 0)), int(row.get('threat_id', 0)), int(row.get('sequence_number', 0)), t),
        'event_time': t, 'serial_number': row.get('serial_number', ''), 'session_id': int(row.get('session_id', 0)), 'sequence_number': int(row.get('sequence_number', 0)),
        'src_ip': row.get('src_ip', ''), 'dst_ip': row.get('dst_ip', ''), 'asset': row.get('dst_ip', '') if nat in NO_NAT else nat,
        'src_port': int(row.get('src_port', 0)), 'dst_port': int(row.get('dst_port', 0)), 'protocol': row.get('protocol', ''), 'application': row.get('application', ''),
        'direction': row.get('direction_class', 'unknown'), 'threat_id': int(row.get('threat_id', 0)), 'threat_name': row.get('threat_name', ''), 'threat_name_norm': norm_name(row.get('threat_name', '')),
        'threat_category': row.get('threat_category', ''), 'family': family(row.get('threat_category', ''), row.get('threat_name', '')),
        'severity': sev if ok else 'unknown', 'severity_valid': 1 if ok else 0, 'action': row.get('action', ''), 'interpretation': interpretation(row.get('action', '')),
        'rule_name': row.get('rule_name', ''), 'log_subtype': row.get('log_subtype', ''),
        'traffic_matched': 1 if row.get('t_session') else 0, 'traffic_action': row.get('t_action', '') or '', 'traffic_end_reason': row.get('t_end_reason', '') or '',
        'traffic_bytes_sent': int(row.get('t_sent') or 0), 'traffic_bytes_received': int(row.get('t_recv') or 0),
    }


def ingest_sql(db: str, threat_table: str, traffic_table: str, direction_sql: str) -> str:
    """Threat events in [t0, t1) joined to their traffic session. The traffic side is searched up to `join_after` seconds after the window (the session row is written at session end)."""
    return f"""
SELECT toUInt32(t.event_time) AS event_time, t.serial_number AS serial_number, t.session_id AS session_id, t.sequence_number AS sequence_number, t.src_ip AS src_ip, t.dst_ip AS dst_ip, t.nat_dst_ip AS nat_dst_ip,
       t.src_port AS src_port, t.dst_port AS dst_port, t.protocol AS protocol, t.application AS application, t.threat_id AS threat_id, t.threat_name AS threat_name, t.threat_category AS threat_category,
       t.severity AS severity, t.action AS action, t.rule_name AS rule_name, t.log_subtype AS log_subtype, t.direction_class AS direction_class,
       m.sid AS t_session, m.act AS t_action, m.ser AS t_end_reason, m.bs AS t_sent, m.br AS t_recv
FROM (SELECT *, {direction_sql} AS direction_class FROM `{db}`.`{threat_table}` WHERE event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}}) AS t
LEFT JOIN (SELECT serial_number AS sn, session_id AS sid, src_ip AS sip, dst_ip AS dip, dst_port AS dp, any(action) AS act, any(session_end_reason) AS ser, sum(bytes_sent) AS bs, sum(bytes_received) AS br
           FROM `{db}`.`{traffic_table}` WHERE event_time >= {{t0:DateTime('UTC')}} - INTERVAL 5 MINUTE AND event_time < {{t1:DateTime('UTC')}} + INTERVAL {{join_after:UInt32}} SECOND
           GROUP BY sn, sid, sip, dip, dp) AS m
  ON m.sn = t.serial_number AND m.sid = t.session_id AND m.sip = t.src_ip AND m.dip = t.dst_ip AND m.dp = t.dst_port
""".strip()
