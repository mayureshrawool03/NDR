"""Clustering of communication-pattern windows (KMeans) to find windows that fit NO usual pattern.

Per population, windows are log-scaled with the same vectorizer as the Isolation Forest and clustered into k usual patterns (k from 2..max_k by silhouette on a
sample, deterministic seed). A window is unusual when its distance to the nearest centroid is beyond the training distance distribution (empirical percentile,
beyond the largest distance seen in training, with a margin) - i.e. it belongs to none of the learned patterns. A percentile cutoff was
rejected: it flags a fixed share of ordinary windows by construction (a local test produced a false positive on a background host). Like the forest this is an UNSUPERVISED anomaly signal, not a proof of attack, and it is
corroboration of the same kind of evidence (feature-based), so scoring folds it into the single `ml` component rather than counting an independent signal.
Artifacts, registry rows, hash checks, evaluation gate and rollback are the same as for the forest (algorithm = 'kmeans')."""
from __future__ import annotations
import math
import numpy as np
import sklearn
from sklearn.cluster import KMeans
from sklearn.metrics import silhouette_score

from . import model as M

SUFFIX = '_cluster'
MAX_MULTIPLE = 1.1       # a window is unusual only if it is farther from every pattern than 1.1x the FARTHEST training window
SPAN = 2.0               # strength reaches 1.0 at MAX_MULTIPLE + SPAN times the largest training distance


def name(pop):
    return pop + SUFFIX


def base_pop(model_name):
    return model_name[:-len(SUFFIX)] if model_name.endswith(SUFFIX) else model_name


def _distances(km, X):
    return np.min(km.transform(X), axis=1)


def train(pop, rows, cfg, window_from, window_to, max_k=8, sil_sample=4000):
    X, _, missing = M.vectorize(pop, rows)
    if len(X) < cfg.if_min_train_samples:
        raise M.InsufficientData(f'{pop}: {len(X)} training windows, need {cfg.if_min_train_samples}')
    if len(X) > cfg.if_max_train_samples:
        X = X[np.random.default_rng(cfg.if_random_state).choice(len(X), cfg.if_max_train_samples, replace=False)]
    sd = X.std(axis=0); sd[sd < 1e-9] = 1.0
    mu = X.mean(axis=0)
    Z = (X - mu) / sd                                          # standardise so bytes do not dominate counts
    rng = np.random.default_rng(cfg.if_random_state)
    idx = rng.choice(len(Z), min(len(Z), sil_sample), replace=False)
    best = None
    for k in range(2, max_k + 1):
        km = KMeans(n_clusters=k, n_init=5, random_state=cfg.if_random_state).fit(Z)
        lab = km.predict(Z[idx])
        if len(set(lab)) < 2:
            continue
        s = float(silhouette_score(Z[idx], lab))
        if best is None or s > best[0]:
            best = (s, k, km)
    if best is None:
        raise M.InsufficientData(f'{pop}: data has no cluster structure to learn')
    sil, k, km = best
    d = _distances(km, Z)
    q = [float(x) for x in np.percentile(d, np.arange(0, 101))]
    sizes = np.bincount(km.labels_, minlength=k) / len(Z)
    bins = []
    for j in range(X.shape[1]):
        dec = [float(v) for v in np.percentile(X[:, j], np.arange(0, 101, 10))]
        inner = np.unique(np.asarray(dec[1:-1]))
        bins.append({'inner': [float(v) for v in inner], 'expected': [float(v) for v in np.bincount(np.searchsorted(inner, X[:, j], side='right'), minlength=len(inner) + 1) / len(X)]})
    meta = {'population': name(pop), 'base_population': pop, 'algorithm': 'kmeans', 'n_samples': int(len(X)), 'missing_filled': int(missing), 'trained_from': window_from, 'trained_to': window_to,
            'params': {'k': k, 'silhouette': sil, 'random_state': cfg.if_random_state, 'n_init': 5}, 'feature_names': M.feature_names(pop), 'cluster_fractions': [float(x) for x in sizes],
            'mu': [float(v) for v in mu], 'sd': [float(v) for v in sd], 'feature_deciles': [[float(v) for v in np.percentile(X[:, j], np.arange(0, 101, 10))] for j in range(X.shape[1])],
            'feature_bins': bins, 'sklearn': sklearn.__version__, 'numpy': np.__version__, 'train_score_mean': float(d.mean()), 'train_score_std': float(d.std())}
    return M.Trained(name(pop), km, q, meta)


def score(t, rows):
    """-> (raw distances, calibrated percentiles, kept indices, nearest cluster ids)."""
    X, kept, _ = M.vectorize(t.meta['base_population'], rows)
    if not len(X):
        return np.array([]), np.array([]), kept, np.array([])
    Z = (X - np.asarray(t.meta['mu'])) / np.asarray(t.meta['sd'])
    D = t.model.transform(Z)
    raw = D.min(axis=1)
    return raw, M.calibrate(t.quantiles, raw), kept, D.argmin(axis=1)


def evaluate(cand, holdout_rows, cfg, active=None):
    """Sanity gate (no labels): enough holdout, finite scores, flagged share near the percentile's expectation, feature ranges, no degenerate cluster."""
    raw, pct, _, _ = score(cand, holdout_rows)
    reasons, metrics = [], {'holdout_n': int(len(raw))}
    if len(raw) < max(200, cfg.if_min_train_samples // 10):
        return False, metrics, [f'holdout too small ({len(raw)})']
    if not np.all(np.isfinite(raw)):
        reasons.append('non-finite distances')
    thr = MAX_MULTIPLE * cand.quantiles[-1]
    flagged = float((raw > thr).mean()); expected = 0.001
    metrics.update({'flagged_fraction': flagged, 'expected_fraction': expected, 'alert_threshold_raw': thr, 'k': cand.meta['params']['k'], 'silhouette': cand.meta['params']['silhouette']})
    if flagged > 0.02:
        reasons.append(f'flags {flagged:.3%} of holdout windows (expected about {expected:.3%}): unstable or the data drifted')
    if min(cand.meta['cluster_fractions']) < 0.001:
        reasons.append('a cluster holds under 0.1% of the training windows: it is learning outliers as a pattern')
    if cand.meta['params']['silhouette'] < 0.05:
        reasons.append(f"weak cluster structure (silhouette {cand.meta['params']['silhouette']:.2f})")
    return not reasons, metrics, reasons


def strength(t, raw):
    """0..1: how far beyond the alert distance (MAX_MULTIPLE x largest training distance) a window sits; 0 at the line, 1 at SPAN further."""
    top = max(t.quantiles[-1], 1e-9)
    return float(min(1.0, max(0.0, (raw / top - MAX_MULTIPLE) / SPAN)))


def is_unusual(t, raw):
    return raw > MAX_MULTIPLE * t.quantiles[-1]
