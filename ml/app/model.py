"""Isolation Forest training, calibration, evaluation and a safe model registry.

An Isolation Forest score is how easily a point is isolated relative to the training data. It is NOT a probability of attack. The raw score
(higher = more unusual) is kept; for display it is also mapped to the empirical percentile of the training score distribution ("more unusual than
99.2% of training windows"). Without labels, evaluation can check stability and sanity, not accuracy, and the reports say so.

Known limit, found by the tests: an Isolation Forest cannot rank a point BEYOND the training range as more unusual than the training extremes (trees split
inside the range it saw). It finds unusual COMBINATIONS within the observed range. Magnitudes never seen before are the job of the statistical and rule
detectors, and of the feature-range checks below (evaluation gate and drift), which compare feature distributions directly rather than IF scores.

Separate populations get separate models (an outbound client profile is not comparable with an external scanner profile)."""
from __future__ import annotations
import hashlib, json, logging, math, os, tempfile, time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

log = logging.getLogger('ndr_ml.model')

# population -> (gate feature that must be present, model features). `*_new_peers` is left out: it depends on relationship-history maturity.
POPULATIONS = {
    'asset_out': ('out_sessions', ['out_sessions', 'out_up', 'out_down', 'out_peers', 'out_dports', 'out_denied', 'out_max_elapsed', 'out_avg_elapsed']),
    'asset_in': ('in_sessions', ['in_sessions', 'in_up', 'in_down', 'in_peers', 'in_dports', 'in_denied', 'in_rst_srv']),
    'asset_ew': ('ewc_sessions', ['ewc_sessions', 'ewc_up', 'ewc_down', 'ewc_peers', 'ewc_dports', 'ewc_denied']),
    'src_scan': ('src_sessions', ['src_sessions', 'src_up', 'src_peers', 'src_dports', 'src_denied', 'src_rst_srv']),
}
ENTITY_TYPE = {'asset_out': 'asset', 'asset_in': 'asset', 'asset_ew': 'asset', 'src_scan': 'src'}
TIME_FEATURES = ['hour_sin', 'hour_cos']
MAX_OUT_OF_RANGE = 0.05


def feature_names(pop):
    return POPULATIONS[pop][1] + TIME_FEATURES


def vectorize(pop, rows):
    """Feature rows (dicts with window_start epoch + features) -> (matrix, kept_indices, missing_count).
    A row joins the population only if its gate feature exists. Other missing features are filled with 0 and counted (a health metric)."""
    gate, cols = POPULATIONS[pop]
    X, kept, missing = [], [], 0
    for i, r in enumerate(rows):
        f = r['features']
        if gate not in f:
            continue
        vals = []
        for c in cols:
            v = f.get(c)
            if v is None or not math.isfinite(v) or v < 0:
                missing += 1
                v = 0.0
            vals.append(math.log1p(v))          # counts, bytes and seconds are heavy-tailed
        h = (int(r['window_start']) % 86400) / 3600.0
        vals += [math.sin(2 * math.pi * h / 24), math.cos(2 * math.pi * h / 24)]
        X.append(vals)
        kept.append(i)
    return np.asarray(X, dtype=np.float64).reshape(len(X), len(cols) + len(TIME_FEATURES)), kept, missing


@dataclass
class Trained:
    pop: str
    model: IsolationForest
    quantiles: list          # training raw-score quantiles at 0,1,...,100 percent
    meta: dict


def raw_scores(model, X):
    return -model.score_samples(X)          # higher = more unusual


def calibrate(quantiles, raw):
    """Empirical percentile (0..1) of a raw score within the training distribution."""
    return np.interp(raw, quantiles, np.linspace(0.0, 1.0, len(quantiles)))


def train(pop, rows, cfg, window_from, window_to):
    X, _, missing = vectorize(pop, rows)
    if len(X) < cfg.if_min_train_samples:
        raise InsufficientData(f'{pop}: {len(X)} training windows, need {cfg.if_min_train_samples}')
    if len(X) > cfg.if_max_train_samples:
        rng = np.random.default_rng(cfg.if_random_state)
        X = X[rng.choice(len(X), cfg.if_max_train_samples, replace=False)]
    m = IsolationForest(n_estimators=cfg.if_n_estimators, contamination='auto', random_state=cfg.if_random_state, n_jobs=1).fit(X)
    s = raw_scores(m, X)
    q = [float(x) for x in np.percentile(s, np.arange(0, 101))]
    deciles = [[float(v) for v in np.percentile(X[:, j], np.arange(0, 101, 10))] for j in range(X.shape[1])]
    bins = []
    for j in range(X.shape[1]):
        inner = np.unique(np.asarray(deciles[j][1:-1]))
        bins.append({'inner': [float(v) for v in inner], 'expected': [float(v) for v in np.bincount(np.searchsorted(inner, X[:, j], side='right'), minlength=len(inner) + 1) / len(X)]})
    meta = {'population': pop, 'feature_deciles': deciles, 'feature_bins': bins, 'n_samples': int(len(X)), 'missing_filled': int(missing), 'trained_from': window_from, 'trained_to': window_to,
            'params': {'n_estimators': cfg.if_n_estimators, 'random_state': cfg.if_random_state, 'contamination': 'auto'},
            'feature_names': feature_names(pop), 'sklearn': sklearn.__version__, 'numpy': np.__version__,
            'train_score_mean': float(s.mean()), 'train_score_std': float(s.std())}
    return Trained(pop, m, q, meta)


class InsufficientData(RuntimeError):
    pass


def evaluate(candidate: Trained, holdout_rows, cfg, active: Optional[Trained] = None):
    """Sanity gate for promotion. Returns (passed, metrics, reasons). No labels exist, so this checks: enough holdout data, finite scores, the
    share of holdout windows above the alert percentile is near what the percentile implies, and agreement (Spearman) with the active model."""
    X, _, _ = vectorize(candidate.pop, holdout_rows)
    reasons, metrics = [], {'holdout_n': int(len(X))}
    if len(X) < max(200, cfg.if_min_train_samples // 10):
        return False, metrics, [f'holdout too small ({len(X)})']
    s = raw_scores(candidate.model, X)
    if not np.all(np.isfinite(s)):
        reasons.append('non-finite scores')
    thr = float(np.interp(cfg.if_alert_percentile / 100.0, np.linspace(0, 1, 101), candidate.quantiles))
    flagged = float((s > thr).mean())
    expected = 1 - cfg.if_alert_percentile / 100.0
    metrics.update({'flagged_fraction': flagged, 'expected_fraction': expected, 'alert_threshold_raw': thr})
    lo = np.array([d[0] for d in candidate.meta['feature_deciles']]); hi = np.array([d[-1] for d in candidate.meta['feature_deciles']])
    span = np.maximum(hi - lo, 1e-9)
    oor = float(((X < lo - 0.05 * span) | (X > hi + 0.05 * span)).any(axis=1).mean())
    metrics['out_of_range_fraction'] = oor
    if oor > MAX_OUT_OF_RANGE:
        reasons.append(f'{oor:.1%} of holdout windows have a feature outside the training range (limit {MAX_OUT_OF_RANGE:.0%}): the data shifted; retrain on a wider span')
    if flagged > max(5 * expected, 0.02):
        reasons.append(f'flags {flagged:.3%} of holdout windows (expected about {expected:.3%}): unstable or the data drifted')
    if active is not None and active.pop == candidate.pop:
        a = raw_scores(active.model, vectorize(active.pop, holdout_rows)[0])
        if len(a) == len(s) and len(s) > 2:
            ra, rc = a.argsort().argsort().astype(float), s.argsort().argsort().astype(float)
            rho = float(np.corrcoef(ra, rc)[0, 1])
            metrics['spearman_vs_active'] = rho
            if not rho >= 0.5:
                reasons.append(f'rank agreement with the active model is low ({rho:.2f})')
    return not reasons, metrics, reasons


def drift(active: Trained, recent_rows) -> Optional[dict]:
    """Per-feature population stability index of recent windows against the training deciles, plus the share outside the training range.
    PSI < 0.1 stable, 0.1-0.25 moderate, > 0.25 significant. Values beyond the training range fall into the edge bins, so a magnitude shift
    (which Isolation Forest scores cannot show) raises PSI."""
    X, _, _ = vectorize(active.pop, recent_rows)
    if len(X) < 100:
        return None
    names, per = feature_names(active.pop), {}
    for j, name in enumerate(names):
        inner = np.asarray(active.meta['feature_bins'][j]['inner'])
        exp = np.asarray(active.meta['feature_bins'][j]['expected'])
        if len(inner) < 2:
            continue
        act = np.bincount(np.searchsorted(inner, X[:, j], side='right'), minlength=len(inner) + 1) / len(X)
        per[name] = float(np.sum((act - exp) * np.log((act + 1e-4) / (exp + 1e-4))))
    if not per:
        return None
    worst = sorted(per.items(), key=lambda kv: -kv[1])[:3]
    psi = worst[0][1]
    return {'psi_max': psi, 'worst_features': worst, 'n': int(len(X)), 'level': 'high' if psi > 0.25 else 'moderate' if psi > 0.1 else 'low'}


# ------------------------------------------------------------------ registry
def _sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]


class ModelStore:
    """Artifacts on a private volume, metadata and SHA-256 in ClickHouse (ndr_ml_model_registry). A file is written to a temp name, fsynced, hashed,
    then renamed, so a half-written file can never be picked up. Loading verifies the hash first (joblib is pickle: only load files we wrote)."""

    def __init__(self, ch, db, model_dir):
        self.ch, self.db, self.dir = ch, db, model_dir
        os.makedirs(model_dir, mode=0o700, exist_ok=True)

    def save_candidate(self, t: Trained, window_from, window_to, metrics, reason=''):
        version = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + hashlib.sha256(json.dumps(t.meta, sort_keys=True, default=str).encode()).hexdigest()[:8]
        name = f'{t.pop}-{version}.joblib'
        fd, tmp = tempfile.mkstemp(dir=self.dir, suffix='.tmp')
        try:
            with os.fdopen(fd, 'wb') as f:
                joblib.dump({'model': t.model, 'quantiles': t.quantiles, 'meta': t.meta}, f)
                f.flush(); os.fsync(f.fileno())
            digest = _sha256(tmp)
            os.chmod(tmp, 0o600)
            os.replace(tmp, os.path.join(self.dir, name))
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        self._register(t.pop, version, 'candidate', t, name, digest, metrics, reason, window_from, window_to)
        return version

    def _register(self, pop, version, status, t, name, digest, metrics, reason, wf, wt, created=None):
        self.ch.insert('ndr_ml_model_registry', [{
            'model_name': pop, 'version': version, 'status': status, 'algorithm': t.meta.get('algorithm', 'isolation_forest'), 'schema_version': 1,
            'feature_names': t.meta['feature_names'], 'params': json.dumps(t.meta['params']), 'trained_from': wf, 'trained_to': wt,
            'n_samples': t.meta['n_samples'], 'metrics': json.dumps({**metrics, 'train_score_mean': t.meta['train_score_mean'], 'train_score_std': t.meta['train_score_std'], 'quantiles': t.quantiles}),
            'artifact_name': name, 'artifact_sha256': digest, 'reason': reason, 'created_at': created or _now(), 'updated_at': _now()}])

    def registry(self, pop):
        return self.ch.query('SELECT * FROM `%s`.ndr_ml_model_registry FINAL WHERE model_name = {m:String} ORDER BY created_at DESC' % self.db, {'m': pop})

    def set_status(self, row, status, reason=''):
        self.ch.insert('ndr_ml_model_registry', [{**{k: row[k] for k in ('model_name', 'version', 'algorithm', 'schema_version', 'feature_names', 'params', 'trained_from', 'trained_to', 'n_samples', 'metrics', 'artifact_name', 'artifact_sha256', 'created_at')},
                                                  'status': status, 'reason': reason, 'updated_at': _now()}])

    def promote(self, pop, version, reason='passed evaluation'):
        rows = self.registry(pop)
        target = next((r for r in rows if r['version'] == version), None)
        if target is None:
            raise KeyError(version)
        for r in rows:
            if r['status'] == 'active' and r['version'] != version:
                self.set_status(r, 'retired', f'replaced by {version}')
        self.set_status(target, 'active', reason)

    def rollback(self, pop, reason='manual rollback', to_version=None):
        """Re-activate the newest retired model whose artifact still verifies (or `to_version`) and retire the current active one. Refuses, changing nothing,
        if no verified target exists. Returns the version now active."""
        rows = self.registry(pop)
        current = next((r for r in rows if r['status'] == 'active'), None)
        for r in rows:
            if r['status'] != 'retired' or (to_version and r['version'] != to_version):
                continue
            try:
                self.load(r)
            except ModelError as e:
                log.error('rollback candidate unusable: %s', e)
                continue
            if current is not None:
                self.set_status(current, 'retired', f'rolled back to {r["version"]}: {reason}'[:500])
            self.set_status(r, 'active', f'rollback: {reason}'[:500])
            return r['version']
        raise ModelError(f'no verified retired model to roll back to for {pop}')

    def reject(self, pop, version, reasons):
        target = next(r for r in self.registry(pop) if r['version'] == version)
        self.set_status(target, 'rejected', '; '.join(reasons)[:500])

    def load(self, row) -> Trained:
        path = os.path.join(self.dir, os.path.basename(row['artifact_name']))      # basename: a registry value can never escape the model dir
        if not os.path.isfile(path):
            raise ModelError(f'artifact missing for {row["model_name"]} {row["version"]}')
        if _sha256(path) != row['artifact_sha256']:
            raise ModelError(f'artifact hash mismatch for {row["model_name"]} {row["version"]}; refusing to load')
        d = joblib.load(path)
        if d['meta'].get('sklearn') != sklearn.__version__:
            raise ModelError(f'trained with scikit-learn {d["meta"].get("sklearn")}, running {sklearn.__version__}; retrain')
        return Trained(row['model_name'], d['model'], d['quantiles'], d['meta'])

    def load_active(self, pop) -> Optional[tuple]:
        """The active model; if its artifact is unusable, the newest retired one that verifies (last known good). None if there is none."""
        rows = self.registry(pop)
        order = [r for r in rows if r['status'] == 'active'] + [r for r in rows if r['status'] == 'retired']
        for r in order:
            try:
                return self.load(r), r
            except ModelError as e:
                log.error('model load failed: %s', e)
        return None


class ModelError(RuntimeError):
    pass
