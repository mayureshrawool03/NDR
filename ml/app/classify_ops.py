"""Engine-side operations for the supervised classifier and for model-rollback commands. The maths and the gates live in supervised.py / model.py; this module only
moves data between ClickHouse and them. It writes nothing but ndr_ml_model_registry, ndr_ml_classifications, ndr_ml_runs and ndr_ml_state."""
from __future__ import annotations
import json, logging, time
from datetime import datetime, timezone

from . import model as M, supervised as SV
from .chclient import ChError

log = logging.getLogger('ndr_ml.classify')
DT = '%Y-%m-%d %H:%M:%S'


def _epoch(s):
    return int(datetime.strptime(str(s)[:19], DT).replace(tzinfo=timezone.utc).timestamp())


def collect_reviews(eng, limit=200_000):
    """Every feedback row joined to its detection's first-window features. Only analyst dispositions are read; the join is done inside ClickHouse."""
    db, ws = eng.cfg.database, eng.cfg.window_sec
    fb = eng.writer.query(f'SELECT detection_id, action, toUInt32(created_at) AS created_at FROM `{db}`.ndr_ml_feedback ORDER BY created_at DESC LIMIT {{lim:UInt32}}', {'lim': limit})
    if not fb:
        return []
    det = eng.writer.query(
        f'SELECT d.detection_id AS detection_id, toUInt32(d.first_seen) AS first_seen, d.category AS category, ft.features AS features '
        f'FROM `{db}`.ndr_ml_detections AS d FINAL INNER JOIN `{db}`.ndr_ml_features AS ft FINAL '
        f'ON ft.entity_type = d.entity_type AND ft.entity = d.entity AND ft.window_sec = {int(ws)} AND ft.window_start = toStartOfInterval(d.first_seen, INTERVAL {int(ws)} SECOND) '
        f'WHERE d.detection_id IN (SELECT detection_id FROM `{db}`.ndr_ml_feedback) LIMIT {{lim:UInt32}}', {'lim': limit})
    info = {r['detection_id']: r for r in det}
    out = []
    for r in fb:
        d = info.get(r['detection_id'])
        if d:
            out.append({'detection_id': r['detection_id'], 'action': r['action'], 'created_at': int(r['created_at']), 'first_seen': int(d['first_seen']), 'category': d['category'], 'features': dict(d['features'] or {})})
    return out


def _gates(cfg):
    return SV.LabelGates(**{k: v for k, v in cfg.supervised.items() if k in SV.LabelGates.__dataclass_fields__})


def _run_log(eng, started, ok, result, version=''):
    eng.writer.insert('ndr_ml_runs', [{'started_at': datetime.fromtimestamp(started, timezone.utc).strftime(DT + '.000'), 'finished_at': datetime.now(timezone.utc).strftime(DT + '.000'),
                                       'kind': 'train_supervised', 'ok': 1 if ok else 0, 'window_from': 0, 'window_to': int(time.time()), 'rows_read': 0, 'entities': 0, 'detections': 0, 'lag_sec': 0.0,
                                       'duration_ms': int((time.time() - started) * 1000), 'model_name': SV.MODEL_NAME, 'model_version': version, 'error': '' if ok else json.dumps(result, default=str)[:500]}])


def train_supervised(eng, promote=True):
    """Train from reviewed detections. Returns a JSON-able report. Refusal (too few labels) is a normal, reported outcome, not an error, and changes nothing."""
    started = time.time()
    try:
        reviews = collect_reviews(eng)
        t, report = SV.train(reviews, _gates(eng.cfg))
    except SV.InsufficientLabels as e:
        res = {'status': 'insufficient_labels', 'reason': str(e), 'note': 'no supervised model exists; heuristic rule categories remain the only classifier'}
        eng.set_state('supervised', 'last_attempt', json.dumps({'at': int(time.time()), **res}))
        _run_log(eng, started, True, res)
        return res
    except Exception as e:
        res = {'status': 'error', 'reason': str(e)[:300]}
        log.exception('supervised training failed; the previous classifier (if any) stays active')
        eng.set_state('supervised', 'last_attempt', json.dumps({'at': int(time.time()), **res}))
        _run_log(eng, started, False, res)
        return res
    ev = report['evaluation']
    st = SV.to_stored(t, report, t.meta['train_from'], t.meta['holdout_to'])
    st.meta['gates'] = t.meta['gates']
    active = eng.store.load_active(SV.MODEL_NAME)
    reasons = list(ev['reasons'])
    if active:
        prev = json.loads(active[1]['metrics'] or '{}').get('macro_f1')
        if prev is not None and ev['macro_f1'] < float(prev) - 0.05:
            reasons.append(f"macro F1 {ev['macro_f1']:.2f} is more than 0.05 below the active model's {float(prev):.2f}")
    metrics = {'macro_f1': ev['macro_f1'], 'per_class': ev['per_class'], 'abstained_fraction': ev['abstained_fraction'], 'benign_false_positive_rate': ev['benign_false_positive_rate'],
               'holdout_n': ev['n'], 'train_counts': report['train_counts'], 'holdout_counts': report['holdout_counts'], 'enabled_classes': report['enabled_classes'],
               'disabled_classes': report['disabled_classes'], 'labelled': report['labelled'], 'calibrated': False, 'note': ev['note']}
    version = eng.store.save_candidate(st, t.meta['train_from'], t.meta['holdout_to'], metrics, 'trained from analyst-reviewed detections')
    ok = not reasons
    if ok and promote:
        eng.store.promote(SV.MODEL_NAME, version)
    elif not ok:
        eng.store.reject(SV.MODEL_NAME, version, reasons)
    res = {'status': 'promoted' if ok and promote else 'candidate' if ok else 'rejected', 'version': version, 'reasons': reasons, 'metrics': metrics}
    eng.set_state('supervised', 'last_attempt', json.dumps({'at': int(time.time()), 'status': res['status'], 'version': version, 'reasons': reasons}))
    if ok and promote:
        eng.set_state('supervised', 'last_success', int(time.time()))
        eng.models_loaded_at = 0.0
    _run_log(eng, started, True, res, version)
    return res


def classify_detections(eng, dets, feats):
    """Attach a labelled supervised opinion to detections - only if an active, verified classifier exists. Never raises into the scoring loop."""
    t = getattr(eng, 'classifier', None)
    if t is None or not dets:
        return 0
    idx = {(f['entity_type'], f['entity'], int(f['window_start'])): f['features'] for f in feats}
    ws, rows = eng.cfg.window_sec, []
    for d in dets:
        try:
            fs = _epoch(d['first_seen'])
            f = idx.get((d['entity_type'], d['entity'], fs - fs % ws))
            if not f:
                continue
            p = SV.predict(t, f)
            rows.append({'detection_id': d['detection_id'], 'model_version': t.meta.get('version', ''), 'predicted_class': p['predicted_class'], 'confidence': p.get('confidence'),
                         'payload': json.dumps({k: v for k, v in p.items() if k not in ('predicted_class', 'confidence')}, default=float)})
        except Exception:
            log.exception('classification of %s skipped', d.get('detection_id'))
    if rows:
        eng.writer.insert('ndr_ml_classifications', rows)
    return len(rows)


def process_rollbacks(eng):
    """Authorised rollback requests ('rollback' rows in ndr_ml_commands, written by the API after RBAC + audit). Each is handled once; the outcome is recorded in
    ndr_ml_state (component 'rollback') so the console can show it. A refused rollback changes nothing."""
    allowed = set(M.POPULATIONS)
    from . import clustering as CL
    allowed |= {CL.name(p) for p in M.POPULATIONS} | {SV.MODEL_NAME}
    try:
        reqs = eng.writer.query(f"SELECT toString(command_id) AS id, actor, params FROM `{eng.cfg.database}`.ndr_ml_commands WHERE command = 'rollback' AND created_at >= now() - INTERVAL 7 DAY ORDER BY created_at LIMIT 20")
    except ChError:
        return None
    done = None
    for r in reqs:
        if eng.get_state('rollback', r['id']) is not None:
            continue
        try:
            p = json.loads(r['params'] or '{}')
            model, ver = p.get('model'), p.get('version') or None
            if model not in allowed:
                raise M.ModelError(f'unknown model {model!r}')
            v = eng.store.rollback(model, f"requested by {str(r['actor'])[:60]}", ver)
            res = {'status': 'done', 'model': model, 'active_version': v, 'actor': r['actor'], 'at': int(time.time())}
            eng.models_loaded_at = 0.0
        except Exception as e:                                          # refused or failed: visible, nothing changed
            res = {'status': 'refused', 'reason': str(e)[:300], 'actor': r['actor'], 'at': int(time.time())}
            log.warning('rollback refused: %s', e)
        eng.set_state('rollback', r['id'], json.dumps(res))
        done = r['id']
    return done
