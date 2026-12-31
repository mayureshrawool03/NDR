"""Multi-event correlation of firewall threat events and traffic, per source over a rolling horizon (default 24 h).

Inputs are real rows: normalised threat events (ndr_ml_threat_events) and inbound traffic aggregates from traffic_logs. The evaluation below is pure (dict in, findings out) so
it is unit-tested with the exact pattern of the real incident that motivated it (a source probing port 80 on many hosts for hours, tripping exploit signatures, then blocked).

What is and is not claimed
  * a threat event is a signature match; success of the exploit is never claimed. Incident details list what evidence is missing.
  * threat events and traffic are joined by the firewall session key (serial_number, session_id, src_ip, dst_ip, dst_port) which matched 100 % of events in the measured data;
    a denied and an allowed event are never merged just because they share an address.
  * volume alone is not malice: repeated denies, thin scans and persistence are leads whose weight comes from the combination (see scoring.py).
"""
from __future__ import annotations
from .findings import Finding
from .threats import INTERPRETATION_TEXT, SEV_RANK

RANK_SEV = {4: 'critical', 3: 'high', 2: 'medium', 1: 'low', 0: 'informational'}
RULESET = '2026.10.2'


# ---------------------------------------------------------------- SQL
def threat_src_sql(db):
    return f"""
SELECT src_ip, count() AS ev, countIf(severity = 'critical') AS crit, countIf(severity = 'high') AS high, countIf(severity_valid = 0) AS invalid,
  uniqExact(threat_id) AS sigs, uniqExact(asset) AS assets, uniqExact(dst_port) AS ports, uniqExact(family) AS families, groupUniqArray(8)(family) AS fam_list,
  countIf(family = 'rce') AS rce, countIf(family = 'command_injection') AS cmdinj,
  countIf(interpretation = 'detected_not_blocked') AS not_blocked, countIf(interpretation = 'detected_not_blocked' AND severity IN ('high', 'critical')) AS hi_not_blocked,
  countIf(interpretation = 'connection_reset') AS resets, countIf(traffic_matched = 1) AS matched, countIf(traffic_matched = 1 AND traffic_bytes_received > {{resp:UInt64}}) AS responded,
  countIf(direction = 'inbound') AS inbound_ev, toUInt32(min(event_time)) AS first_ts, toUInt32(max(event_time)) AS last_ts,
  max(multiIf(severity = 'critical', 4, severity = 'high', 3, severity = 'medium', 2, severity = 'low', 1, 0)) AS maxsev_rank,
  max(multiIf(severity = 'critical' AND interpretation = 'detected_not_blocked', 2, severity = 'critical', 1, 0)) AS crit_kind
FROM `{db}`.ndr_ml_threat_events FINAL
WHERE day >= toDate({{t0:DateTime('UTC')}}) AND event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}}
GROUP BY src_ip""".strip()


def threat_hourly_sql(db):
    return f"""
SELECT src_ip, max(c) AS max_hour_high, max(c_all) AS max_hour_all FROM (
  SELECT src_ip, toStartOfHour(event_time) AS h, countIf(severity IN ('high', 'critical')) AS c, count() AS c_all FROM `{db}`.ndr_ml_threat_events FINAL
  WHERE day >= toDate({{t0:DateTime('UTC')}}) AND event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}} GROUP BY src_ip, h) GROUP BY src_ip""".strip()


def threat_pair_sql(db):
    return f"""
SELECT src_ip, asset, uniqExact(threat_id) AS sigs, uniqExact(family) AS fams, count() AS ev, max(multiIf(severity = 'critical', 4, severity = 'high', 3, severity = 'medium', 2, severity = 'low', 1, 0)) AS maxsev_rank
FROM `{db}`.ndr_ml_threat_events FINAL WHERE day >= toDate({{t0:DateTime('UTC')}}) AND event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}} AND direction = 'inbound'
GROUP BY src_ip, asset HAVING sigs >= {{min_sigs:UInt32}} OR fams >= {{min_fams:UInt32}}""".strip()


def threat_asset_sql(db):
    return f"""
SELECT asset, uniqExact(src_ip) AS srcs, count() AS ev, uniqExact(family) AS fams, uniqExact(threat_id) AS sigs, groupUniqArray(5)(src_ip) AS src_sample,
       toUInt32(min(event_time)) AS first_ts, toUInt32(max(event_time)) AS last_ts, max(multiIf(severity = 'critical', 4, severity = 'high', 3, severity = 'medium', 2, severity = 'low', 1, 0)) AS maxsev_rank
FROM `{db}`.ndr_ml_threat_events FINAL WHERE day >= toDate({{t0:DateTime('UTC')}}) AND event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}} AND direction = 'inbound'
GROUP BY asset HAVING srcs >= {{min_srcs:UInt32}}""".strip()


def threat_app_sql(db):
    return f"""
SELECT asset, application, count() AS ev, uniqExact(threat_id) AS sigs, uniqExact(src_ip) AS srcs, toUInt32(min(event_time)) AS first_ts, toUInt32(max(event_time)) AS last_ts
FROM `{db}`.ndr_ml_threat_events FINAL WHERE day >= toDate({{t0:DateTime('UTC')}}) AND event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}} AND direction = 'inbound'
GROUP BY asset, application HAVING ev >= {{min_ev:UInt32}}""".strip()


def threat_refs_sql(db):
    return f"""
SELECT src_ip, event_id, toUInt32(event_time) AS t, serial_number, session_id, threat_name, severity, action, dst_port, asset, family, interpretation, traffic_matched
FROM `{db}`.ndr_ml_threat_events FINAL WHERE day >= toDate({{t0:DateTime('UTC')}}) AND event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}} AND src_ip IN {{srcs:Array(String)}}
ORDER BY src_ip, multiIf(severity = 'critical', 4, severity = 'high', 3, severity = 'medium', 2, severity = 'low', 1, 0) DESC, event_time DESC LIMIT 20 BY src_ip""".strip()


def threat_sigs_sql(db):
    return f"""
SELECT src_ip, any(threat_name) AS name, threat_id, any(severity) AS severity, any(family) AS family, any(interpretation) AS interpretation, count() AS n, groupUniqArray(3)(action) AS actions
FROM `{db}`.ndr_ml_threat_events FINAL WHERE day >= toDate({{t0:DateTime('UTC')}}) AND event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}} AND src_ip IN {{srcs:Array(String)}}
GROUP BY src_ip, threat_id ORDER BY src_ip, n DESC LIMIT 12 BY src_ip""".strip()


def traffic_profile_sql(db, table, direction_sql, server_asset):
    """Inbound (external -> internal) traffic per source over the horizon. Candidates are sources with threat events, many targets, many denies, or a long presence; thin per-window volume is
    exactly the case the 5-minute detectors cannot see."""
    return f"""
SELECT src_ip, count() AS sessions, countIf(action = 'allow') AS allowed, countIf(action != 'allow') AS denied, uniqExact({server_asset}) AS assets, uniqExact(dst_port) AS ports,
  sum(bytes_sent) AS bytes_up, sum(bytes_received) AS bytes_down, uniqExact(toStartOfHour(event_time)) AS hours,
  toUInt32(min(event_time)) AS first_ts, toUInt32(max(event_time)) AS last_ts,
  toUInt32(minIf(event_time, action = 'allow')) AS first_allow, toUInt32(maxIf(event_time, action = 'allow')) AS last_allow,
  toUInt32(minIf(event_time, action != 'allow')) AS first_deny, toUInt32(maxIf(event_time, action != 'allow')) AS last_deny,
  topKIf(1)(rule_name, action != 'allow')[1] AS deny_rule, groupUniqArray(6)(dst_port) AS port_sample
FROM `{db}`.`{table}`
WHERE event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}} AND ({direction_sql}) = 'inbound'
GROUP BY src_ip
HAVING src_ip IN {{threat_srcs:Array(String)}} OR assets >= {{scan_targets:UInt32}} OR denied >= {{min_denied:UInt32}} OR hours >= {{persist_hours:UInt32}}
ORDER BY sessions DESC LIMIT {{max_cand:UInt32}}""".strip()


def traffic_hourly_sql(db, table, direction_sql):
    return f"""
SELECT src_ip, toUInt32(toStartOfHour(event_time)) AS h, countIf(action = 'allow') AS allowed, countIf(action != 'allow') AS denied
FROM `{db}`.`{table}` WHERE event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}} AND ({direction_sql}) = 'inbound' AND src_ip IN {{srcs:Array(String)}}
GROUP BY src_ip, h ORDER BY src_ip, h""".strip()


# ---------------------------------------------------------------- evaluation
def _t(ts):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(int(ts), timezone.utc).strftime('%Y-%m-%d %H:%M UTC')


def _floor5(t):
    return int(t) - int(t) % 300


def stages(p):
    """Observed stages for one source, ordered by their real timestamps. Each carries the count it rests on; the labels are correlation-derived, the timestamps are facts."""
    out = []
    tr, th = p.get('traffic') or {}, p.get('threat') or {}
    first_threat = th.get('first_ts')
    if tr and tr.get('assets', 0) >= 3 and tr.get('first_ts') and (not first_threat or tr['first_ts'] < first_threat):
        out.append({'stage': 'reconnaissance', 'start': tr['first_ts'], 'end': first_threat or tr['last_ts'], 'basis': f"{tr['assets']} distinct internal targets contacted, {tr['sessions']} sessions"})
    if th:
        out.append({'stage': 'exploit_signatures', 'start': th['first_ts'], 'end': th['last_ts'], 'basis': f"{th['ev']} firewall threat events, {th['sigs']} signatures, {th['assets']} destination(s)"})
    if tr and tr.get('first_deny') and th and tr['first_deny'] > th['first_ts']:
        out.append({'stage': 'blocked', 'start': tr['first_deny'], 'end': tr['last_deny'], 'basis': f"{tr['denied']} sessions denied" + (f" by rule {tr['deny_rule']}" if tr.get('deny_rule') else '')})
    elif tr and tr.get('last_allow') and th and tr['last_allow'] > th['last_ts']:
        out.append({'stage': 'continued_activity', 'start': th['last_ts'], 'end': tr['last_allow'], 'basis': 'allowed sessions continued after the last signature match'})
    return sorted(out, key=lambda s: s['start'])


def missing_evidence(p, has_asset_inventory=False):
    m = ['Whether any exploit succeeded: a signature match and a firewall reset do not show the target was compromised (no host, EDR or response-content telemetry in this data).']
    if not has_asset_inventory:
        m.append('Asset criticality and ownership: no asset inventory is configured, so the targeted systems are not weighted by importance.')
    m.append('Request content and URLs: flow and threat logs do not carry payloads or HTTP paths.')
    m.append('Threat-intelligence reputation for the source: no feed is integrated.')
    th = p.get('threat') or {}
    if th and th.get('matched', 0) < th.get('ev', 0):
        m.append(f"Traffic session for {th['ev'] - th['matched']} of {th['ev']} events was not (yet) found; direction and bytes for those are unknown.")
    if th and th.get('invalid'):
        m.append(f"{th['invalid']} threat event(s) had an invalid severity field (parsing issue upstream) and are excluded from severity counts.")
    return m


def evaluate(inputs, cfg):
    """inputs: dict(threat_src=[rows], threat_hourly={src: row}, threat_pair=[rows], threat_asset=[rows], threat_app=[rows], traffic={src: row}, traffic_hourly={src: [rows]},
    refs={src: [rows]}, sigs={src: [rows]}). Returns (findings, details_by_src)."""
    C = cfg.campaign
    findings, details = [], {}
    srcs = {r['src_ip']: dict(r) for r in inputs['threat_src']}
    profiles = {}
    for ip in set(srcs) | set(inputs['traffic']):
        profiles[ip] = {'src_ip': ip, 'threat': srcs.get(ip), 'traffic': inputs['traffic'].get(ip), 'hourly': inputs['traffic_hourly'].get(ip, []),
                        'refs': inputs['refs'].get(ip, []), 'sigs': inputs['sigs'].get(ip, []), 'hour_max': inputs['threat_hourly'].get(ip, {})}

    def mk(p, cat, rule, strength, text, *, first_ts, last_ts, n, fw=True, direction='inbound', extra=None, observed=None):
        th = p.get('threat') or {}
        fw_sev = RANK_SEV.get(th.get('maxsev_rank', -1), '') if (fw and th.get('ev')) else ''
        # the interpretation describes the TOP-severity events: alert-only (session continued) vs reset by the firewall
        alert_only = (fw_sev == 'critical' and th.get('crit_kind') == 2) or (fw_sev == 'high' and th.get('hi_not_blocked', 0) > 0)
        interp = 'detected_not_blocked' if alert_only else ('connection_reset' if th.get('resets') else ('detected_not_blocked' if th.get('not_blocked') else ''))
        refs = [r['event_id'] for r in p['refs'][:20]] if fw else []
        asset = ''
        if th.get('assets') == 1 and p['refs']:
            asset = p['refs'][0].get('asset', '')
        elif (p.get('traffic') or {}).get('assets') == 1:
            asset = ''
        tctx = {}
        if fw and th.get('ev'):
            tctx = {'names': [s['name'] for s in p['sigs'][:5]], 'families': sorted(th.get('fam_list') or []), 'actions': sorted({a for s in p['sigs'] for a in s.get('actions', [])}),
                    'dst_ports': sorted({int(r['dst_port']) for r in p['refs']})[:10], 'severity': [fw_sev]}
        findings.append(Finding('rule', cat, direction, 'src', p['src_ip'], _floor5(first_ts), 300, src_ip=p['src_ip'], dst_ip='', asset=asset, rule_id=rule, rule_version=RULESET,
                                rule_strength=max(0.0, min(1.0, strength)), observed=observed or {}, evidence=[text], fw_severity=fw_sev, fw_interpretation=interp if fw_sev else '',
                                first_ts=int(first_ts), last_ts=int(last_ts), obs_count=int(n), refs=refs, threat=tctx))

    for ip, p in profiles.items():
        th, tr = p['threat'], p['traffic']
        if th and th['inbound_ev']:
            ev, sev_name = th['ev'], RANK_SEV.get(th['maxsev_rank'], '')
            ctx = f"{ev} firewall threat event(s) from {ip} ({th['sigs']} signature(s), {th['assets']} destination(s), first {_t(th['first_ts'])}, last {_t(th['last_ts'])})"
            if th['crit'] >= 1:
                kind = 'the firewall only ALERTED, so the session was not reset' if th['crit_kind'] == 2 else 'the firewall reset the connection'
                mk(p, 'critical_exploit_attempt', 'critical_signature', 0.5 if th['crit_kind'] == 2 else 0.3,
                   f"{th['crit']} CRITICAL firewall signature match(es) from this source; {kind}. {ctx}. A signature match indicates an attempted exploit, not a successful one.",
                   first_ts=th['first_ts'], last_ts=th['last_ts'], n=th['crit'], observed={'critical_events': th['crit'], 'events': ev, 'signatures': th['sigs']})
            hm = (p['hour_max'] or {}).get('max_hour_high', 0)
            if hm >= C['repeated_exploit_min']:
                mk(p, 'repeated_exploitation', 'repeated_high_severity', min(1, hm / (4 * C['repeated_exploit_min'])),
                   f"{hm} high/critical threat events from this source within one hour (rule threshold {C['repeated_exploit_min']}). {ctx}.",
                   first_ts=th['first_ts'], last_ts=th['last_ts'], n=ev, observed={'high_critical_in_hour': hm, 'events': ev, 'signatures': th['sigs']})
            if th['rce'] >= C['family_repeat_min']:
                mk(p, 'repeated_rce_indicators', 'repeated_rce', min(1, th['rce'] / (4 * C['family_repeat_min'])),
                   f"{th['rce']} remote-code-execution signature matches from this source (threshold {C['family_repeat_min']}). Signature matches are attempts, not confirmed execution.",
                   first_ts=th['first_ts'], last_ts=th['last_ts'], n=th['rce'], observed={'rce_events': th['rce'], 'events': ev})
            if th['cmdinj'] >= C['family_repeat_min']:
                mk(p, 'repeated_command_injection', 'repeated_command_injection', min(1, th['cmdinj'] / (4 * C['family_repeat_min'])),
                   f"{th['cmdinj']} command-injection signature matches from this source (threshold {C['family_repeat_min']}). Attempts, not confirmed execution.",
                   first_ts=th['first_ts'], last_ts=th['last_ts'], n=th['cmdinj'], observed={'command_injection_events': th['cmdinj'], 'events': ev})
            if th['assets'] >= C['many_targets_min']:
                mk(p, 'one_source_many_targets', 'threat_many_targets', min(1, th['assets'] / (4 * C['many_targets_min'])),
                   f"threat signatures from one source against {th['assets']} different destinations (threshold {C['many_targets_min']}): a sweep rather than a single target. {ctx}.",
                   first_ts=th['first_ts'], last_ts=th['last_ts'], n=ev, observed={'targets': th['assets'], 'events': ev})
            if th['ports'] >= C['many_ports_min']:
                mk(p, 'one_source_many_ports', 'threat_many_ports', min(1, th['ports'] / (4 * C['many_ports_min'])),
                   f"threat signatures across {th['ports']} destination ports from one source (threshold {C['many_ports_min']}). {ctx}.",
                   first_ts=th['first_ts'], last_ts=th['last_ts'], n=ev, observed={'ports': th['ports'], 'events': ev})
            if th['hi_not_blocked']:
                mk(p, 'exploit_not_blocked', 'high_signature_alert_only', min(1, 0.4 + th['hi_not_blocked'] / 10),
                   f"{th['hi_not_blocked']} high/critical signature match(es) were logged with action ALERT: the firewall did not reset or drop those sessions. This shows the traffic continued, not that the target was compromised.",
                   first_ts=th['first_ts'], last_ts=th['last_ts'], n=th['hi_not_blocked'], observed={'alert_only_high_critical': th['hi_not_blocked'], 'events': ev})
            if th['responded'] and th['crit'] + th['high'] > 0:
                mk(p, 'exploit_possible_response', 'signature_with_server_response', min(1, 0.3 + th['responded'] / 10),
                   f"{th['responded']} signature-bearing session(s) returned more than {C['responded_bytes']:,} bytes from the target. The target answered; whether the content was the exploit's goal is not visible in these logs.",
                   first_ts=th['first_ts'], last_ts=th['last_ts'], n=th['responded'], observed={'sessions_with_server_bytes': th['responded'], 'events': ev})
        if th and th['inbound_ev'] < th['ev']:
            ne = th['ev'] - th['inbound_ev']
            if th['maxsev_rank'] >= 3:
                mk(p, 'threat_from_internal_asset', 'internal_asset_signature', 0.5,
                   f"{ne} threat event(s) where this address is the source but the traffic was not inbound (outbound or internal). An internal system triggering exploit/spyware signatures can mean a compromised host or a scanner; verify the asset.",
                   first_ts=th['first_ts'], last_ts=th['last_ts'], n=ne, direction='outbound', observed={'non_inbound_events': ne})
        if tr:
            if tr['assets'] >= (C['slow_scan_targets_with_threat'] if th else C['slow_scan_targets']):
                per_t = tr['sessions'] / max(1, tr['assets'])
                mk(p, 'slow_horizontal_scan', 'slow_scan', min(1, tr['assets'] / (4 * C['slow_scan_targets'])),
                   f"{ip} contacted {tr['assets']} distinct internal targets ({tr['sessions']} sessions, about {per_t:.1f} per target) on {tr['ports']} port(s) over {(tr['last_ts'] - tr['first_ts']) / 3600:.1f} h. Per 5-minute window this is quiet, which is why the window detectors miss it. CDNs, crawlers and monitoring services can look similar.",
                   first_ts=tr['first_ts'], last_ts=tr['last_ts'], n=tr['sessions'], fw=False, observed={'targets': tr['assets'], 'ports': tr['ports'], 'sessions': tr['sessions']})
            span = tr['last_ts'] - tr['first_ts']
            # persistence alone is internet background (850 of 77 k sources/day qualify): it counts only with firewall signatures or a pattern of denies
            if tr['hours'] >= C['persistent_hours'] and span >= C['persistent_span_sec'] and (tr['assets'] >= 3 or tr['ports'] >= 3) and (th or tr['denied'] >= C['repeated_denied_min']):
                mk(p, 'persistent_probing', 'persistent_source', min(1, tr['hours'] / (3 * C['persistent_hours'])),
                   f"active in {tr['hours']} separate hours over {span / 3600:.1f} h against {tr['assets']} target(s) and {tr['ports']} port(s). Persistence is a lead; legitimate monitors also recur.",
                   first_ts=tr['first_ts'], last_ts=tr['last_ts'], n=tr['sessions'], fw=bool(th), observed={'active_hours': tr['hours'], 'span_hours': round(span / 3600, 1), 'targets': tr['assets']})
            if tr['denied'] >= C['repeated_denied_min']:
                mk(p, 'repeated_denied_connections', 'repeated_denied_campaign', min(1, tr['denied'] / (5 * C['repeated_denied_min'])),
                   f"{tr['denied']} sessions from this source were denied over the horizon (threshold {C['repeated_denied_min']}). Denies alone do not show malicious intent.",
                   first_ts=tr['first_deny'] or tr['first_ts'], last_ts=tr['last_deny'] or tr['last_ts'], n=tr['denied'], fw=False, observed={'denied': tr['denied'], 'allowed': tr['allowed']})
            if tr['allowed'] >= 1 and tr['denied'] >= 3 and tr['first_deny'] and tr['first_allow'] and tr['first_allow'] < tr['first_deny']:
                before = [h for h in p['hourly'] if h['h'] < tr['first_deny'] - tr['first_deny'] % 3600 + 3600]
                allowed_before = sum(int(h['allowed']) for h in before)
                thr_before = th['ev'] if th and th['first_ts'] < tr['first_deny'] else 0
                mk(p, 'allowed_then_blocked', 'allowed_then_blocked', min(1, 0.3 + (0.4 if thr_before else 0) + min(0.3, allowed_before / 100)),
                   f"{allowed_before or tr['allowed']} sessions from this source were ALLOWED from {_t(tr['first_allow'])} and the source was denied from {_t(tr['first_deny'])}" +
                   (f" by rule {tr['deny_rule']}" if tr.get('deny_rule') else '') + (f"; {thr_before} threat signature event(s) occurred in the allowed phase" if thr_before else '') +
                   ". The block appeared after the exposure window; review what the allowed sessions reached.",
                   first_ts=tr['first_allow'], last_ts=tr['last_deny'], n=tr['allowed'] + tr['denied'], fw=bool(thr_before), observed={'allowed_before_block': allowed_before or tr['allowed'], 'denied_after': tr['denied'], 'threat_events_in_allowed_phase': thr_before})
        st = stages(p)
        kinds = [s['stage'] for s in st]
        if 'exploit_signatures' in kinds and len(kinds) >= 3 or ('reconnaissance' in kinds and 'exploit_signatures' in kinds):
            mk(p, 'multi_stage_source_activity', 'multi_stage', min(1, 0.3 + 0.2 * len(kinds)),
               'Ordered activity from one source: ' + ' -> '.join(f"{s['stage'].replace('_', ' ')} ({s['basis']})" for s in st) + '. The order is from real timestamps; calling it an attack chain is an analyst judgement.',
               first_ts=st[0]['start'], last_ts=max(s['end'] for s in st), n=sum(1 for _ in st), observed={'stages': len(st)})
        details[ip] = {'stages': st, 'signatures': p['sigs'], 'refs': p['refs'], 'missing_evidence': missing_evidence(p), 'traffic': tr, 'threat': th,
                       'interpretation': {k: INTERPRETATION_TEXT[k] for k in ('detected_not_blocked', 'connection_reset', 'dropped_or_blocked')}}

    for r in inputs['threat_pair']:
        p = profiles.get(r['src_ip']) or {'src_ip': r['src_ip'], 'threat': srcs.get(r['src_ip']), 'traffic': None, 'hourly': [], 'refs': inputs['refs'].get(r['src_ip'], []), 'sigs': inputs['sigs'].get(r['src_ip'], []), 'hour_max': {}}
        th = p['threat'] or {}
        if r['sigs'] >= C['multi_signature_min'] or r['fams'] >= C['multi_family_min'] + 1:
            mk(p, 'multiple_exploit_categories', 'multi_signature_one_destination', min(1, r['sigs'] / (6 * C['multi_signature_min'])),
               f"{r['sigs']} different signatures across {r['fams']} attack families from {r['src_ip']} against one destination ({r['asset']}). Multiple signatures can be one scanner's toolkit rather than several attackers.",
               first_ts=th.get('first_ts', 0), last_ts=th.get('last_ts', 0), n=r['ev'], observed={'signatures': r['sigs'], 'families': r['fams'], 'events_vs_destination': r['ev']})
            findings[-1].asset = r['asset']
    for r in inputs['threat_asset']:
        if r['srcs'] >= C['distributed_sources_min']:
            findings.append(Finding('rule', 'distributed_targeting', 'inbound', 'asset', r['asset'], _floor5(r['first_ts']), 300, src_ip='', dst_ip=r['asset'], asset=r['asset'], rule_id='distributed_sources', rule_version=RULESET,
                                    rule_strength=min(1, r['srcs'] / (4 * C['distributed_sources_min'])), observed={'sources': r['srcs'], 'events': r['ev'], 'signatures': r['sigs']},
                                    evidence=[f"{r['srcs']} different external sources triggered {r['ev']} threat events ({r['sigs']} signatures) against {r['asset']} (threshold {C['distributed_sources_min']}). Sample: {', '.join(r['src_sample'])}. Many scanners hit exposed services; this is not coordination by itself."],
                                    fw_severity='', fw_interpretation='', first_ts=int(r['first_ts']), last_ts=int(r['last_ts']), obs_count=int(r['ev']), threat={'sources': list(r['src_sample'])}))
    for r in inputs['threat_app']:
        findings.append(Finding('rule', 'repeated_attacks_same_application', 'inbound', 'asset', r['asset'], _floor5(r['first_ts']), 300, dst_ip=r['asset'], asset=r['asset'], rule_id='same_application',
                                rule_version=RULESET, rule_strength=min(1, r['ev'] / (5 * C['same_application_min'])), observed={'events': r['ev'], 'signatures': r['sigs'], 'sources': r['srcs']},
                                evidence=[f"{r['ev']} threat events ({r['sigs']} signatures, {r['srcs']} source(s)) against application '{r['application']}' on {r['asset']} (threshold {C['same_application_min']})."],
                                first_ts=int(r['first_ts']), last_ts=int(r['last_ts']), obs_count=int(r['ev']), threat={'applications': [r['application']]}))
    return findings, details
