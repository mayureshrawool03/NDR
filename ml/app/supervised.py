"""Supervised attack-category classifier, trained ONLY from analyst-reviewed detections.

There is no ground-truth dataset for this network. Labels come from analyst feedback on detections (ndr_ml_feedback): `confirmed_attack` -> the
detection's category; `false_positive` / `benign_anomaly` -> 'benign'. Nothing is ever labelled automatically, and an unreviewed detection is never a
training row. If the labels do not satisfy the gates below, training REFUSES (`InsufficientLabels`) and no model exists: the heuristic rules stay the only
classifier, and the UI/API must not present any supervised prediction.

Quality gates (all configurable via `LabelGates`):
  * one label per detection (the newest reviewed disposition wins; `suspicious` / status changes are not labels);
  * a class is enabled only with >= min_per_class labels in TRAIN and >= min_holdout_per_class in the later HOLDOUT; a disabled class is never predicted;
  * the split is chronological by detection first_seen (the holdout is strictly later than the train rows), so a repeat of the same campaign cannot sit on
    both sides, and a gap of `embargo_sec` is dropped between them;
  * at least min_classes enabled classes including 'benign'.
Promotion additionally needs holdout macro-F1 >= min_macro_f1 and every enabled class' precision >= min_precision. These numbers measure agreement with
analyst labels on the later period, not accuracy against the truth, and reviewers choose what to review (selection bias). The report says so.

Prediction returns `insufficient_evidence` when the top class probability or its margin over the runner-up is too low, or when any required feature is
missing. Probabilities are the forest's vote shares and are NOT calibrated unless `calibrated` is set in the metadata (only done with enough holdout rows)."""
from __future__ import annotations
import math
from dataclasses import dataclass, field
from typing import Optional

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import precision_recall_fscore_support

MODEL_NAME = 'attack_classifier'
INSUFFICIENT = 'insufficient_evidence'
BENIGN = 'benign'
ATTACK_ACTIONS = {'confirmed_attack'}
BENIGN_ACTIONS = {'false_positive', 'benign_anomaly'}
LIMITATIONS = ('trained on analyst-reviewed detections only (selection bias: analysts review what alerted); labels agree with analysts, not with ground truth; '
               'a flow-log model cannot see payloads or authentication outcomes; probabilities are not calibrated probabilities of compromise')


class InsufficientLabels(RuntimeError):
    pass


@dataclass
class LabelGates:
    min_per_class: int = 30
    min_holdout_per_class: int = 8
    min_classes: int = 2
    min_total: int = 120
    holdout_fraction: float = 0.25
    embargo_sec: int = 3600
    min_macro_f1: float = 0.6
    min_precision: float = 0.6
    min_confidence: float = 0.6
    min_margin: float = 0.2
    n_estimators: int = 200
    seed: int = 42


@dataclass
class Trained:
    model: RandomForestClassifier
    classes: list
    features: list
    meta: dict = field(default_factory=dict)


def label_rows(reviews):
    """reviews: dicts {detection_id, first_seen (epoch), category, action, created_at, features{name: value}}. -> (labelled rows, dropped counts).
    Newest disposition per detection wins; only attack/benign dispositions are labels."""
    latest = {}
    for r in reviews:
        k = r['detection_id']
        if k not in latest or r.get('created_at', 0) >= latest[k].get('created_at', 0):
            latest[k] = r
    out, dropped = [], {'not_a_label': 0, 'no_features': 0, 'no_category': 0}
    for r in latest.values():
        a = r.get('action')
        if a in ATTACK_ACTIONS:
            label = r.get('category') or ''
            if not label or label == BENIGN or label == INSUFFICIENT:
                dropped['no_category'] += 1; continue
        elif a in BENIGN_ACTIONS:
            label = BENIGN
        else:
            dropped['not_a_label'] += 1; continue
        if not r.get('features'):
            dropped['no_features'] += 1; continue
        out.append({**r, 'label': label})
    return sorted(out, key=lambda r: r['first_seen']), dropped


def chronological_split(rows, gates: LabelGates):
    """Earlier rows train, later rows hold out, with an embargo gap. Returns (train, holdout)."""
    if not rows:
        return [], []
    cut_idx = int(len(rows) * (1 - gates.holdout_fraction))
    cut_ts = rows[min(cut_idx, len(rows) - 1)]['first_seen']
    train = [r for r in rows if r['first_seen'] < cut_ts - gates.embargo_sec]
    hold = [r for r in rows if r['first_seen'] >= cut_ts]
    return train, hold


def _count(rows):
    c = {}
    for r in rows:
        c[r['label']] = c.get(r['label'], 0) + 1
    return c


def _matrix(rows, feats):
    X = np.zeros((len(rows), len(feats)))
    for i, r in enumerate(rows):
        for j, f in enumerate(feats):
            v = r['features'].get(f)
            X[i, j] = math.log1p(max(0.0, float(v))) if v is not None and math.isfinite(float(v)) else 0.0
    return X


def train(reviews, gates: Optional[LabelGates] = None, feature_names=None):
    """-> (Trained | None, report). Raises InsufficientLabels with the exact reason; the report is always JSON-serialisable."""
    g = gates or LabelGates()
    rows, dropped = label_rows(reviews)
    report = {'labelled': len(rows), 'dropped': dropped, 'gates': g.__dict__.copy(), 'limitations': LIMITATIONS}
    if len(rows) < g.min_total:
        raise InsufficientLabels(f'{len(rows)} reviewed labels, need {g.min_total}; no supervised model is trained')
    if feature_names:
        feats = list(feature_names)
    else:                                   # features present for at least half of the labelled rows: detections of different entity types carry different feature families
        cov = {}
        for r in rows:
            for k in r['features']:
                cov[k] = cov.get(k, 0) + 1
        feats = sorted(k for k, n in cov.items() if n >= 0.5 * len(rows))
        if len(feats) < 3:
            raise InsufficientLabels(f'only {len(feats)} feature(s) are common to at least half of the reviewed detections; the labelled rows are too heterogeneous to learn from')
    train_rows, hold = chronological_split(rows, g)
    tc, hc = _count(train_rows), _count(hold)
    enabled = sorted(c for c in tc if tc[c] >= g.min_per_class and hc.get(c, 0) >= g.min_holdout_per_class)
    report.update({'train_counts': tc, 'holdout_counts': hc, 'enabled_classes': enabled,
                   'disabled_classes': {c: f'train {tc.get(c, 0)}/{g.min_per_class}, holdout {hc.get(c, 0)}/{g.min_holdout_per_class}' for c in sorted(set(tc) | set(hc)) if c not in enabled}})
    if BENIGN not in enabled or len(enabled) < g.min_classes:
        raise InsufficientLabels(f'enabled classes {enabled}: need {BENIGN!r} plus at least {g.min_classes - 1} attack class(es) meeting the per-class label minimums; ' + str(report['disabled_classes']))
    tr = [r for r in train_rows if r['label'] in enabled]
    ho = [r for r in hold if r['label'] in enabled]
    clf = RandomForestClassifier(n_estimators=g.n_estimators, class_weight='balanced', min_samples_leaf=2, random_state=g.seed, n_jobs=1)
    clf.fit(_matrix(tr, feats), [r['label'] for r in tr])
    t = Trained(clf, list(clf.classes_), feats, {})
    ev = evaluate(t, ho, g)
    report['evaluation'] = ev
    t.meta = {'classes': t.classes, 'features': feats, 'n_train': len(tr), 'n_holdout': len(ho), 'train_from': tr[0]['first_seen'], 'train_to': tr[-1]['first_seen'],
              'holdout_from': ho[0]['first_seen'], 'holdout_to': ho[-1]['first_seen'], 'calibrated': False, 'passed': ev['passed'], 'gates': g.__dict__.copy(), 'limitations': LIMITATIONS}
    return t, report


def evaluate(t: Trained, holdout, g: LabelGates):
    """Holdout metrics on analyst labels, per class. `passed` is the promotion gate."""
    y = [r['label'] for r in holdout]
    pred = [predict(t, r['features'], g)['predicted_class'] for r in holdout]
    labels = t.classes + [INSUFFICIENT]
    p, r_, f, s = precision_recall_fscore_support(y, pred, labels=t.classes, zero_division=0)
    per = {c: {'precision': float(p[i]), 'recall': float(r_[i]), 'f1': float(f[i]), 'support': int(s[i])} for i, c in enumerate(t.classes)}
    macro = float(np.mean(f))
    abstained = sum(1 for x in pred if x == INSUFFICIENT) / max(1, len(pred))
    # false-positive rate: benign-labelled detections predicted as an attack class
    ben = [x for x, yy in zip(pred, y) if yy == BENIGN]
    fpr = sum(1 for x in ben if x not in (BENIGN, INSUFFICIENT)) / len(ben) if ben else None
    reasons = []
    if macro < g.min_macro_f1:
        reasons.append(f'macro F1 {macro:.2f} < {g.min_macro_f1}')
    for c, m in per.items():
        if c != BENIGN and m['precision'] < g.min_precision:
            reasons.append(f'{c} precision {m["precision"]:.2f} < {g.min_precision}')
    return {'per_class': per, 'macro_f1': macro, 'abstained_fraction': abstained, 'benign_false_positive_rate': fpr, 'n': len(holdout), 'labels_evaluated': labels,
            'passed': not reasons, 'reasons': reasons,
            'note': 'agreement with analyst labels on a later period; not accuracy against ground truth'}


def predict(t: Trained, features: dict, gates: Optional[LabelGates] = None):
    """One prediction with its evidence. Never raises for a bad feature row: it abstains."""
    g = gates or LabelGates(**{k: v for k, v in t.meta.get('gates', {}).items() if k in LabelGates.__dataclass_fields__})
    base = {'model': 'supervised_rf', 'limitations': LIMITATIONS, 'calibrated': bool(t.meta.get('calibrated')),
            'evidence_needed': 'analyst confirmation; predicted class is a hypothesis from flow features only'}
    missing = [f for f in t.features if features.get(f) is None]
    if len(missing) > len(t.features) // 2:
        return {**base, 'predicted_class': INSUFFICIENT, 'confidence': None, 'alternatives': [], 'reason': f'{len(missing)} of {len(t.features)} required features missing', 'missing_features': missing[:10]}
    X = _matrix([{'features': features}], t.features)
    proba = t.model.predict_proba(X)[0]
    order = np.argsort(-proba)
    alts = [{'class': t.classes[i], 'probability': float(proba[i])} for i in order[:3]]
    top = float(proba[order[0]]); margin = top - (float(proba[order[1]]) if len(order) > 1 else 0.0)
    if top < g.min_confidence or margin < g.min_margin:
        return {**base, 'predicted_class': INSUFFICIENT, 'confidence': top, 'alternatives': alts, 'reason': f'top probability {top:.2f} / margin {margin:.2f} below the minimums ({g.min_confidence}/{g.min_margin})'}
    imp = sorted(zip(t.features, t.model.feature_importances_, X[0]), key=lambda x: -x[1] * (x[2] > 0))[:5]
    return {**base, 'predicted_class': t.classes[order[0]], 'confidence': top, 'alternatives': alts,
            'supporting_features': [{'feature': n, 'importance': float(i), 'value_log1p': float(v)} for n, i, v in imp], 'missing_features': missing[:10]}


# --------------------------------------------------------------------- registry adapter
def to_stored(t: Trained, report: dict, window_from, window_to):
    """Wrap for ModelStore (same artifact, hash and registry path as the other models)."""
    from . import model as M
    meta = {**t.meta, 'population': MODEL_NAME, 'algorithm': 'random_forest', 'feature_names': t.features, 'n_samples': t.meta['n_train'], 'trained_from': window_from, 'trained_to': window_to,
            'params': {'n_estimators': t.model.n_estimators, 'random_state': t.model.random_state, 'class_weight': 'balanced'}, 'train_score_mean': 0.0, 'train_score_std': 0.0, 'sklearn': sklearn_version()}
    return M.Trained(MODEL_NAME, t.model, [], meta)


def from_stored(st) -> Trained:
    return Trained(st.model, list(st.meta['classes']), list(st.meta['features']), st.meta)


def sklearn_version():
    import sklearn
    return sklearn.__version__
