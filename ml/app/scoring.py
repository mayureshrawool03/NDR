"""Explainable risk scoring, detection merging (deduplication) and investigation correlation.

risk = 100 * (1 - prod(1 - w_i * c_i)) over the evidence components that are available, c_i in 0..1 (see below), w_i configurable. Independent signals
reinforce each other; one signal alone is bounded by its own weight. The score is a ranking aid on a 0-100 scale. It is not a probability.

Severity comes from configurable cut points, then a guard: `high` needs two independent signals (statistical, ML, rule, threat-log match), `critical`
needs a deterministic rule or a threat-log match as well. An unusual number alone cannot raise a critical incident. Every cap is written into the
detection so the analyst sees why."""
from __future__ import annotations
import hashlib, json, math
from datetime import datetime, timezone

from .stats import to_unit

SEVERITIES = ('informational', 'low', 'medium', 'high', 'critical')
REACHED_CATEGORIES = {'exploit_not_blocked', 'exploit_possible_response', 'threat_from_internal_asset'}
FW_VALUE = {'informational': 0.1, 'low': 0.25, 'medium': 0.45, 'high': 0.7, 'critical': 0.95}


def severity_for(risk, cuts):
    return SEVERITIES[sum(risk >= c for c in cuts)]


def detection_id(category, entity_type, entity, first_ts, suppression_sec):
    bucket = int(first_ts) // suppression_sec
    return hashlib.sha256(f'{category}|{entity_type}|{entity}|{bucket}'.encode()).hexdigest()[:32]


def investigation_id(entity_type, entity, day):
    return hashlib.sha256(f'inv|{entity_type}|{entity}|{day}'.encode()).hexdigest()[:32]


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d %H:%M:%S.000')


def components(findings, cfg, observations, categories_on_entity, threat_hits, criticality):
    """-> (dict name -> {value, weight, available, note})"""
    w = cfg.weights
    stat = [f for f in findings if f.algorithm == 'statistical']
    ml = [f for f in findings if f.algorithm in ('isolation_forest', 'clustering')]      # same kind of evidence (feature distance): one component, the stronger of the two
    rule = [f for f in findings if f.algorithm == 'rule']
    thr = cfg.if_alert_percentile / 100.0
    fw = [f for f in findings if f.fw_severity]
    c = {
        'statistical': {'value': max((to_unit(f.z, cfg.z_threshold, cfg.z_max) for f in stat), default=0.0), 'present': bool(stat)},
        'ml': {'value': max(((f.ml_percentile - thr) / max(1e-9, 1 - thr) for f in ml), default=0.0), 'present': bool(ml)},
        'rule': {'value': max(((0.5 + 0.5 * f.rule_strength) if f.baseline_checked else (0.25 + 0.25 * f.rule_strength) for f in rule), default=0.0), 'present': bool(rule),
                 'note': 'includes a static-threshold rule with no baseline to confirm it is unusual for the asset' if any(not f.baseline_checked for f in rule) else ''},
        'firewall': {'value': max((FW_VALUE.get(f.fw_severity, 0.0) * (1.0 if f.fw_interpretation == 'detected_not_blocked' else 0.8) for f in fw), default=0.0), 'present': bool(fw),
                     'note': 'original firewall severity (kept separately); a signature match is an attempt indicator, not proof of compromise' if fw else ''},
        'repeat': {'value': min(1.0, max(0, observations - 1) / 10.0), 'present': observations > 1},
        'correlation': {'value': min(1.0, max(0, categories_on_entity - 1) / 3.0), 'present': categories_on_entity > 1},
    }
    if threat_hits is None:
        c['threat_intel'] = {'value': 0.0, 'present': False, 'unavailable': True, 'note': 'no threat-intelligence or threat-log lookup was possible'}
    else:
        c['threat_intel'] = {'value': min(1.0, 0.6 + 0.1 * math.log10(max(1, threat_hits))) if threat_hits else 0.0, 'present': threat_hits > 0, 'note': f'{threat_hits} firewall threat-log event(s) involving this address in the period'}
    for k, v in c.items():
        v['weight'] = float(w.get(k, 0.0))
        v['value'] = float(max(0.0, min(1.0, v['value'])))
        v['contribution'] = v['weight'] * v['value']
    return c, criticality


def risk_from(comps, criticality=None):
    p = 1.0
    for v in comps.values():
        if not v.get('unavailable'):
            p *= 1.0 - v['contribution']
    risk = 100.0 * (1.0 - p)
    if criticality is not None:
        risk = min(100.0, risk * (0.8 + 0.4 * criticality))
    return risk


def severity_with_guard(risk, comps, cfg, fw_severity='', fw_interpretation=''):
    sev = severity_for(risk, cfg.severity_cuts)
    independent = sum(1 for k in ('statistical', 'ml', 'rule', 'threat_intel', 'firewall') if comps[k]['present'])
    reason = f'risk {risk:.0f} falls in the {sev} band'
    if sev in ('high', 'critical') and independent < 2:
        sev, reason = 'medium', f'{reason}; capped at medium because only {independent} independent signal supports it'
    elif sev == 'critical' and not (comps['rule']['present'] or comps['threat_intel']['present'] or comps['firewall']['present']):
        sev, reason = 'high', f'{reason}; capped at high because no deterministic rule, firewall signature or threat-log match supports it'
    if fw_severity:
        kind = 'detected_not_blocked' if fw_interpretation == 'detected_not_blocked' else 'reset'
        floor = cfg.firewall_floor.get(kind, {}).get(fw_severity)
        if floor and SEVERITIES.index(floor) > SEVERITIES.index(sev):
            sev, reason = floor, f'{reason}; raised to {floor} because the original firewall severity is {fw_severity} and the firewall action was {"alert only (session continued)" if kind == "detected_not_blocked" else "a reset"} (floor policy, not lowered by behaviour models)'
    return sev, reason


class FwView:
    def __init__(self, severity, interpretation):
        self.fw_severity, self.fw_interpretation = severity, interpretation


def merge(findings, existing, cfg, now_ts, threat_hits_by_entity=None, criticality=None, entity_incidents=None, recent_ids=None):
    """Group findings by (category, entity, suppression bucket) into detections; fold into `existing` (detection_id -> row) so repeats update a
    single row. Returns (detection_rows, investigation_rows). Re-running the same windows changes nothing (windows are a set)."""
    threat_hits_by_entity = threat_hits_by_entity or {}
    criticality = criticality or {}
    groups = {}
    for f in findings:
        first = f.window_start
        # a campaign's first event moves when the sliding horizon drops old events, so a detection for the same (category, entity) updated recently keeps its id
        did = (recent_ids or {}).get((f.category, f.entity_type, f.entity)) or detection_id(f.category, f.entity_type, f.entity, first, cfg.suppression_sec)
        groups.setdefault(did, []).append(f)
    cats_by_entity = {}
    for did, fs in groups.items():
        cats_by_entity.setdefault((fs[0].entity_type, fs[0].entity), set()).add(fs[0].category)
    for r in existing.values():
        cats_by_entity.setdefault((r['entity_type'], r['entity']), set()).add(r['category'])

    dets = []
    for did, fs in groups.items():
        f0 = fs[0]
        old = existing.get(did)
        old_obs = json.loads(old['observed']) if old else {}
        windows = sorted(set(old_obs.get('windows', [])) | {f.window_start for f in fs})[-500:]
        first_ts = min([min(windows)] + [f.first_ts for f in fs if f.first_ts])
        last_ts = max([max(windows) + f0.window_sec] + [f.last_ts for f in fs if f.last_ts])
        if any(f.first_ts for f in fs) and old_obs.get('first_ts'):
            first_ts = min(first_ts, int(old_obs['first_ts']))
        peak = dict(old_obs.get('peak', {}))
        for f in fs:
            for k, v in f.observed.items():
                if isinstance(v, (int, float)) and v > peak.get(k, float('-inf')):
                    peak[k] = v
        old_sc = json.loads(old['score_components']) if old and old.get('score_components') else {}
        algos = sorted({f.algorithm for f in fs} | set(old_sc.get('algorithms', [])))
        comps, crit = components(fs, cfg, len(windows), len(cats_by_entity[(f0.entity_type, f0.entity)]),
                                 threat_hits_by_entity.get(f0.entity), criticality.get(f0.asset or f0.entity))
        if old_sc:          # keep the strongest evidence seen so far across runs
            prev = old_sc.get('components', {})
            for k, v in comps.items():
                pv = prev.get(k)
                if pv and not v.get('unavailable') and pv.get('value', 0) > v['value']:
                    v['value'], v['contribution'], v['present'] = pv['value'], v['weight'] * pv['value'], pv.get('present', True)
        fw_old = old_obs.get('fw', {})
        fws = [f for f in fs if f.fw_severity] + ([FwView(fw_old['severity'], fw_old.get('interpretation', ''))] if fw_old.get('severity') else [])
        fw_top = max(fws, key=lambda f: (SEVERITIES.index(f.fw_severity) if f.fw_severity in SEVERITIES else -1, f.fw_interpretation == 'detected_not_blocked'), default=None)
        risk = risk_from(comps, crit)
        sev, sev_reason = severity_with_guard(risk, comps, cfg, fw_top.fw_severity if fw_top else '', fw_top.fw_interpretation if fw_top else '')
        ev = []
        for f in sorted(fs, key=lambda x: -(x.z or x.ml_percentile or x.rule_strength or 0)):
            for t in f.evidence:
                if t not in ev:
                    ev.append(t)
        if old:
            for t in json.loads(old['evidence']):
                if t not in ev:
                    ev.append(t)
        best = max(fs, key=lambda x: (x.algorithm == 'rule', x.z or 0, x.ml_percentile or 0))
        day = datetime.fromtimestamp(first_ts, timezone.utc).date().isoformat()
        base = dict(json.loads(old['baseline'])) if old else {}
        for f in fs:
            base.update(f.baseline)
        refs = list(dict.fromkeys([r for f in fs for r in f.refs] + (json.loads(old['event_refs']) if old and old.get('event_refs') else [])))[:50]
        threat = dict(old_obs.get('threat', {}))
        for f in fs:
            for k, v in f.threat.items():
                threat[k] = sorted(set(threat.get(k, [])) | set(v)) if isinstance(v, list) and isinstance(threat.get(k, []), list) else v
        is_threat = bool(threat) or bool(refs) or bool(fw_top)
        rel = {'table': 'threat_logs' if is_threat else 'traffic_logs', 'kind': 'threat' if is_threat else 'traffic', 'from': _iso(first_ts)[:19], 'to': _iso(last_ts)[:19], 'entity_type': f0.entity_type, 'entity': f0.entity, 'direction': f0.direction}
        obs_n = max([f.obs_count for f in fs] + [0])
        dets.append({
            'detection_id': did, 'day': old['day'] if old else day, 'first_seen': _iso(first_ts), 'last_seen': _iso(last_ts),
            'src_ip': best.src_ip, 'dst_ip': best.dst_ip, 'dst_host': '', 'asset': best.asset, 'category': f0.category,
            'severity': sev, 'risk_score': round(risk, 2), 'raw_score': float(max(f.raw_score for f in fs)),
            'algorithm': algos[0] if len(algos) == 1 else 'combined', 'rule_id': ','.join(sorted({f.rule_id for f in fs if f.rule_id})),
            'rule_version': next((f.rule_version for f in fs if f.rule_version), ''), 'model_name': next((f.model_name for f in fs if f.model_name), ''),
            'model_version': next((f.model_version for f in fs if f.model_version), ''), 'entity_type': f0.entity_type, 'entity': f0.entity,
            'window_sec': f0.window_sec, 'baseline': json.dumps(base, default=float),
            'observed': json.dumps({'direction': f0.direction, 'windows': windows, 'peak': peak, 'first_ts': first_ts, 'threat': threat,
                                    'fw': {'severity': fw_top.fw_severity, 'interpretation': fw_top.fw_interpretation} if fw_top else {}}, default=float),
            'original_severity': fw_top.fw_severity if fw_top else '', 'event_refs': json.dumps(refs),
            'evidence': json.dumps(ev[:12]),
            'score_components': json.dumps({'algorithms': algos, 'components': comps, 'criticality': crit, 'risk': round(risk, 2), 'severity_reason': sev_reason, 'weights_source': 'configuration', 'note': 'ranking score 0-100, not a probability'}, default=float),
            'related_events': json.dumps(rel), 'status': 'open', 'observations': max(len(windows), obs_n),
            'investigation_id': investigation_id(f0.entity_type, f0.entity, day), 'updated_at': _iso(now_ts),
        })
    # Evidence cap. A firewall signature match is an attempt; unless something shows the attempt was not mitigated (alert-only high/critical signature, the target answering with data,
    # or an internal system as the source) the severity of EVERY detection of that entity is bounded by the original firewall severity (critical -> cfg.mitigated_cap, default high;
    # medium stays medium). The original severity stays on the record and the reason is written into the score explanation.
    reached = {(d['entity_type'], d['entity']) for d in dets if d['category'] in REACHED_CATEGORIES}
    top_fw = {}

    def _osev(d):
        v = d.get('original_severity') or ''
        if not v and d.get('observed'):
            try:
                v = json.loads(d['observed']).get('fw', {}).get('severity', '')
            except (ValueError, TypeError):
                v = ''
        return v
    for d in list(dets) + list(existing.values()):
        k, v = (d['entity_type'], d['entity']), _osev(d)
        if d['category'] in REACHED_CATEGORIES:
            reached.add(k)
        if v in SEVERITIES and (k not in top_fw or SEVERITIES.index(v) > SEVERITIES.index(top_fw[k])):
            top_fw[k] = v
    for d in dets:
        k = (d['entity_type'], d['entity'])
        if k in reached or k not in top_fw:
            continue
        cap = {'critical': cfg.mitigated_cap, 'high': 'high', 'medium': 'medium', 'low': 'low', 'informational': 'low'}[top_fw[k]]
        if SEVERITIES.index(d['severity']) > SEVERITIES.index(cap):
            sc = json.loads(d['score_components'])
            sc['severity_reason'] += f"; capped at {cap}: the strongest original firewall severity for this source is {top_fw[k]} and nothing shows the attempt got through (no alert-only high/critical signature, no data returned by the target)"
            d['severity'], d['score_components'] = cap, json.dumps(sc, default=float)
    # One incident per entity episode, not per calendar day: a campaign that crosses midnight stays one incident. An entity with a recent incident keeps its id; otherwise the id
    # derives from the earliest detection of this batch. Detections already stored keep the id they have.
    entity_incidents = entity_incidents or {}
    first_by_entity = {}
    for d in dets:
        k = (d['entity_type'], d['entity'])
        t = int(datetime.strptime(d['first_seen'][:19], '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc).timestamp())
        first_by_entity[k] = min(t, first_by_entity.get(k, t))
    for d in dets:
        k = (d['entity_type'], d['entity'])
        old = existing.get(d['detection_id'])
        d['investigation_id'] = (old.get('investigation_id') if old and old.get('investigation_id') else None) or entity_incidents.get(k) or \
            investigation_id(k[0], k[1], datetime.fromtimestamp(first_by_entity[k], timezone.utc).date().isoformat())
    return dets, build_investigations(dets, existing)


def build_investigations(dets, existing):
    by = {}
    for d in dets:
        by.setdefault(d['investigation_id'], []).append(d)
    out = []
    for iid, ds in by.items():
        cats = sorted({d['category'] for d in ds})
        risk = min(100.0, max(d['risk_score'] for d in ds) + 5.0 * (len(cats) - 1))
        top = max(ds, key=lambda d: d['risk_score'])
        out.append({'investigation_id': iid, 'day': top['day'], 'first_seen': min(d['first_seen'] for d in ds), 'last_seen': max(d['last_seen'] for d in ds),
                    'key_type': top['entity_type'], 'key_value': top['entity'], 'severity': max((d['severity'] for d in ds), key=SEVERITIES.index),
                    'risk_score': round(risk, 2), 'original_severity': max((d.get('original_severity', '') for d in ds), key=lambda x: SEVERITIES.index(x) if x in SEVERITIES else -1), 'detection_ids': sorted(d['detection_id'] for d in ds), 'categories': cats,
                    'summary': f"{len(ds)} detection(s) on {top['entity']}: {', '.join(c.replace('_', ' ') for c in cats)}", 'status': 'open', 'updated_at': top['updated_at']})
    return out


def merge_incident(new, old):
    """Fold this run's view of an incident into the stored one. build_investigations only sees the detections of one batch, so without this a later run would drop the earlier detection ids."""
    if not old:
        return new
    ids = sorted(set(old.get('detection_ids') or []) | set(new['detection_ids']))
    cats = sorted(set(old.get('categories') or []) | set(new['categories']))
    sev = max([new['severity'], old.get('severity') or 'informational'], key=SEVERITIES.index)
    osev = max([new.get('original_severity', ''), old.get('original_severity') or ''], key=lambda x: SEVERITIES.index(x) if x in SEVERITIES else -1)
    out = dict(new)
    out.update(detection_ids=ids, categories=cats, severity=sev, original_severity=osev, risk_score=max(float(new['risk_score']), float(old.get('risk_score') or 0)),
               first_seen=min(str(new['first_seen']), str(old['first_seen'])), last_seen=max(str(new['last_seen']), str(old['last_seen'])), day=str(old.get('day') or new['day']),
               summary=f"{len(ids)} detection(s) on {new['key_value']}: {', '.join(c.replace('_', ' ') for c in cats)}")
    return out
