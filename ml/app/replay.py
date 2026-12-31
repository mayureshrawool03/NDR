"""Historical replay: runs real stored traffic through the same code path as live scoring and writes NO features and NO detections (the only write is the idempotent first-seen
relationship table, which is a record of real history).
Prints what would have been detected and how many alerts per day it implies, so thresholds can be judged before they go live. There are no labels,
so this reports volume, latency (windows) and stability, not accuracy."""
from __future__ import annotations
import collections, json


def replay(eng, t0, t1):
    ws, step = eng.cfg.window_sec, 6 * eng.cfg.window_sec
    sev, cat, total, top = collections.Counter(), collections.Counter(), 0, []
    t = t0 - t0 % ws
    while t < t1:
        e = min(t + step, t1)
        feats, _ = eng.extract(t, e)                    # relationships are updated here too: first-seen is tracked from real history, idempotently
        fs, _ = eng.detect(feats, t)
        dets, _ = eng.persist(fs, e, dry_run=True)
        for d in dets:
            sev[d['severity']] += 1; cat[d['category']] += 1; total += 1; top.append((d['risk_score'], d['severity'], d['category'], d['entity'], d['first_seen']))
        t = e
    days = max(1e-9, (t1 - t0) / 86400)
    print(json.dumps({'from': t0, 'to': t1, 'detections': total, 'per_day': round(total / days, 1), 'by_severity': sev, 'by_category': cat, 'top': sorted(top, reverse=True)[:20],
                      'note': 'no detections were written; no labels exist, so false-positive rate cannot be measured, only alert volume'}, indent=2, default=str))
    return 0
