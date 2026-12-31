"""Backtest of a proposed rule change against REAL stored history. Nothing is written except the result summary (ndr_ml_state): detections are computed in memory
(dry run) twice over the same windows, once with the current effective configuration and once with the proposed change, and the difference is reported.
Limits, stated in the result: there are no labels, so this measures alert VOLUME and which entities change, not accuracy. Only per-window traffic rules are replayed;
threat-correlation (campaign) thresholds work over a rolling 24 h horizon and are not backtested. The window is at most 24 h and the run has a time budget."""
from __future__ import annotations
import collections, json, time

from . import rules_admin as RA

MAX_HOURS = 24


def _summ(dets, rule_id):
    sev, cat, ents = collections.Counter(), collections.Counter(), {}
    for d in dets:
        sev[d['severity']] += 1
        cat[d['category']] += 1
        if rule_id and d.get('rule_id') == rule_id:
            ents[d['entity']] = max(ents.get(d['entity'], 0), float(d['risk_score']))
    return sev, cat, ents


def run(eng, req, budget_sec=600, now=None):
    """Returns the JSON-serialisable result for one request {id, rule_id, enabled, params, hours}."""
    now = int(now or time.time())
    catalog = RA.load_catalog()
    rule = catalog.get(req.get('rule_id'))
    if rule is None:
        return {'status': 'rejected', 'reason': f"unknown rule {req.get('rule_id')!r}"}
    clean, errs = RA.validate_params(rule, req.get('params') or {})
    if errs:
        return {'status': 'rejected', 'reason': '; '.join(errs)}
    if rule['group'] != 'traffic':
        return {'status': 'unsupported', 'reason': 'threat-correlation rules work over a rolling 24 h horizon of firewall threat events and are not replayed here; their thresholds take effect on the next correlation run'}
    hours = max(1, min(MAX_HOURS, int(req.get('hours') or 24)))
    ws = eng.cfg.window_sec
    t1 = ((now - eng.cfg.watermark_lag_sec) // ws) * ws
    t0 = t1 - hours * 3600
    trial_cfg, trial_disabled, _ = RA.effective(eng.cfg, [{'rule_id': rule['id'], 'enabled': 1 if req.get('enabled', True) else 0, 'params': json.dumps(clean)}])
    cur_cfg, cur_disabled = eng.cfg, set(eng.disabled_rules)
    cur_d, new_d, covered_to, deadline = [], [], t0, time.time() + budget_sec
    saved_loaded = eng.admin_loaded_at
    eng.admin_loaded_at = float('inf')                         # stop detect() from reloading the live configuration while we swap it
    try:
        t, step = t0 - t0 % ws, 6 * ws
        while t < t1 and time.time() < deadline:
            e = min(t + step, t1)
            feats, _ = eng.extract(t, e)
            for cfg, dis, out in ((cur_cfg, cur_disabled, cur_d), (trial_cfg, trial_disabled, new_d)):
                eng.cfg, eng.disabled_rules = cfg, dis
                fs, _ = eng.detect(feats, t)
                dets, _ = eng.persist(fs, e, dry_run=True)
                out.extend(dets)
            covered_to, t = e, e
    finally:
        eng.cfg, eng.disabled_rules, eng.admin_loaded_at = cur_cfg, cur_disabled, saved_loaded
    days = max(1e-9, (covered_to - t0) / 86400)
    (cs, cc, ce), (ns, nc, ne) = _summ(cur_d, rule['id']), _summ(new_d, rule['id'])
    return {
        'status': 'done' if covered_to >= t1 else 'partial', 'rule_id': rule['id'], 'from': t0, 'to': covered_to, 'requested_to': t1, 'hours_covered': round((covered_to - t0) / 3600, 2),
        'proposed': {'enabled': bool(req.get('enabled', True)), 'params': clean},
        'current': {'detections': len(cur_d), 'per_day': round(len(cur_d) / days, 1), 'by_severity': dict(cs), 'rule_entities': len(ce)},
        'proposed_result': {'detections': len(new_d), 'per_day': round(len(new_d) / days, 1), 'by_severity': dict(ns), 'rule_entities': len(ne)},
        'delta': {'detections': len(new_d) - len(cur_d), 'rule_entities_added': sorted(set(ne) - set(ce))[:20], 'rule_entities_removed': sorted(set(ce) - set(ne))[:20]},
        'note': 'No labels exist, so this reports alert volume and which entities change, not accuracy. Only per-window traffic rules are replayed. Nothing was written to detections.',
    }
