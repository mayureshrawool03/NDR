"""Signal detectors: statistical deviation, deterministic rules, Isolation Forest. Each returns Findings with the numbers and sentences that explain
them. They do not decide severity (scoring.py does) and never block or change anything."""
from __future__ import annotations
import math
from dataclasses import dataclass, field
from typing import Optional

from . import model as M
from . import baseline as B
from .baseline import BaselineSet
from .config import RULESET_VERSION
from .stats import robust_z

# Statistical watch list: feature -> (category, direction, minimum absolute value before a deviation is considered, label). A tiny
# absolute change on a quiet asset (3 -> 12 sessions) is not worth a z-score, so the floor is part of the definition.
WATCH = {
    'in_sessions':   ('inbound_traffic_spike', 'inbound', 300, 'inbound sessions'),
    'in_up':         ('inbound_traffic_spike', 'inbound', 200 * 1024**2, 'bytes received from external sources'),
    'in_denied':     ('repeated_denied_connections', 'inbound', 100, 'denied inbound sessions'),
    'out_up':        ('outbound_volume_anomaly', 'outbound', 50 * 1024**2, 'bytes sent to external destinations'),
    'out_sessions':  ('outbound_connection_anomaly', 'outbound', 300, 'outbound sessions'),
    'out_peers':     ('outbound_fanout_anomaly', 'outbound', 30, 'distinct external destinations'),
    'out_dports':    ('abnormal_destination_ports', 'outbound', 15, 'distinct destination ports'),
    'out_denied':    ('failed_outbound_connections', 'outbound', 50, 'denied outbound sessions'),
    'out_new_peers': ('new_external_destinations', 'outbound', 10, 'first-seen external destinations'),
    'out_max_elapsed': ('long_session', 'outbound', 3600, 'longest outbound session (s)'),
    'ewc_peers':     ('lateral_movement_indicator', 'east_west', 15, 'distinct internal servers contacted'),
    'ewc_new_peers': ('lateral_movement_indicator', 'east_west', 5, 'first-seen internal relationships'),
    'ewc_dports':    ('lateral_movement_indicator', 'east_west', 8, 'distinct internal ports contacted'),
    'src_sessions':  ('inbound_traffic_spike', 'inbound', 500, 'sessions from one external source'),
    'in_thr_events': ('threat_event_surge', 'inbound', 5, 'firewall threat events against one asset'),
    'src_thr_events': ('threat_event_surge', 'inbound', 5, 'firewall threat events from one source'),
    'src_dports':    ('port_scan', 'inbound', 30, 'distinct destination ports probed'),
    'src_peers':     ('port_scan', 'inbound', 25, 'distinct internal targets'),
}


@dataclass
class Finding:
    algorithm: str                  # statistical | rule | isolation_forest | clustering
    category: str
    direction: str
    entity_type: str
    entity: str                     # internal asset IP, or the external source IP for entity_type 'src'
    window_start: int               # epoch seconds
    window_sec: int
    src_ip: str = ''
    dst_ip: str = ''
    asset: str = ''
    rule_id: str = ''
    rule_version: str = ''
    model_name: str = ''
    model_version: str = ''
    raw_score: float = 0.0
    z: Optional[float] = None
    ml_percentile: Optional[float] = None
    rule_strength: float = 0.0      # 0..1, how far past the rule threshold
    baseline_checked: bool = True   # False: a static threshold fired because the asset has no usable baseline yet (weaker evidence)
    observed: dict = field(default_factory=dict)
    baseline: dict = field(default_factory=dict)
    evidence: list = field(default_factory=list)
    # threat / campaign evidence (all optional)
    fw_severity: str = ''           # ORIGINAL firewall severity of the strongest event; never altered
    fw_interpretation: str = ''     # detected_not_blocked | connection_reset | dropped_or_blocked
    first_ts: int = 0               # real first / last event time (epoch) when the finding spans more than one window
    last_ts: int = 0
    obs_count: int = 0              # number of underlying events (firewall events or sessions)
    refs: list = field(default_factory=list)
    threat: dict = field(default_factory=dict)


def _fmt(label, v):
    if 'bytes' in label:
        for unit, div in (('GiB', 1024**3), ('MiB', 1024**2), ('KiB', 1024)):
            if abs(v) >= div:
                return f'{v / div:.1f} {unit}'
        return f'{v:.0f} B'
    return f'{v:,.0f}'


def _sides(et, entity, direction, f):
    """src_ip / dst_ip / asset for display. Inbound to an asset: the peer is not known per window (many peers), so only the asset is set."""
    if et == 'src':
        return entity, '', ''
    if direction == 'outbound':
        return entity, '', entity
    return '', entity, entity if direction == 'inbound' else entity


def _lk(bl, r, feat, cfg):
    """Baseline of an asset window for `feat`, using the IST hour / hour-of-week buckets the baseline builder uses."""
    if not bl:
        return None
    hour, week = B.time_buckets(r['window_start'])
    return bl.lookup('asset', r['entity'], feat, hour, cfg.min_baseline_samples, week)


def statistical(rows, bl: BaselineSet, cfg):
    out = []
    for r in rows:
        if r['entity_type'] == 'global':
            continue
        hour, week = B.time_buckets(r['window_start'])
        for feat, (cat, direction, floor, label) in WATCH.items():
            v = r['features'].get(feat)
            if v is None or v < floor:
                continue
            b = bl.lookup(r['entity_type'], r['entity'], feat, hour, cfg.min_baseline_samples, week)
            if b is None:
                continue
            z = robust_z(v, b.median, b.mad, b.n, cfg.min_baseline_samples, floor_abs=max(1.0, floor / 10))
            if z is None or z < cfg.z_threshold:
                continue
            s, d, a = _sides(r['entity_type'], r['entity'], direction, r['features'])
            out.append(Finding('statistical', cat, direction, r['entity_type'], r['entity'], int(r['window_start']), int(r['window_sec']),
                               src_ip=s, dst_ip=d, asset=a, z=float(z), raw_score=float(z),
                               observed={feat: v}, baseline={feat: {'median': b.median, 'mad': b.mad, 'p95': b.p95, 'n': b.n, 'level': b.level, 'hour_bucket': b.bucket}},
                               evidence=[f'{label}: {_fmt(label, v)} in this window; typical is {_fmt(label, b.median)} (median of {b.n} windows, {b.level.replace("_", " ")}), robust z = {z:.1f}, threshold {cfg.z_threshold:g}']))
    return out


def rules(rows, cfg, bl: BaselineSet = None):
    R, out = cfg.rules, []

    def judge(r, feat, value, min_z):
        """Is `value` unusual for THIS asset? -> (fire, baseline_checked, note, baseline). A constant, high value that is normal for the asset (a host that is always
        blocked, a proxy with many destinations) must not alert every window. With no usable baseline the static threshold still fires, but as weaker evidence."""
        b = _lk(bl, r, feat, cfg)
        if b is None:
            return True, False, ' (static threshold only: this asset has no baseline yet)', {}
        z = robust_z(value, b.median, b.mad, b.n, cfg.min_baseline_samples, floor_abs=max(1.0, b.median * 0.1))
        if z is None or z < min_z:
            return False, True, '', {}
        return True, True, f'; unusual for this asset (typical {b.median:,.0f}, robust z = {z:.1f})', {feat: {'median': b.median, 'mad': b.mad, 'p95': b.p95, 'n': b.n, 'level': b.level}}

    def add(r, rule, cat, direction, strength, observed, text, baseline=None, checked=True):
        s, d, a = _sides(r['entity_type'], r['entity'], direction, r['features'])
        out.append(Finding('rule', cat, direction, r['entity_type'], r['entity'], int(r['window_start']), int(r['window_sec']), src_ip=s, dst_ip=d, asset=a,
                           rule_id=rule, rule_version=RULESET_VERSION, rule_strength=max(0.0, min(1.0, strength)), baseline_checked=checked, observed=observed, baseline=baseline or {}, evidence=[text]))

    for r in rows:
        f = r['features']
        if r['entity_type'] == 'src':
            c = R['port_scan']
            if f.get('src_dports', 0) >= c['min_dports'] and f.get('src_sessions', 0) >= c['min_sessions']:
                add(r, 'port_scan', 'port_scan', 'inbound', f['src_dports'] / (4 * c['min_dports']),
                    {'distinct_ports': f['src_dports'], 'targets': f.get('src_peers'), 'sessions': f['src_sessions'], 'denied': f.get('src_denied', 0)},
                    f"external source touched {f['src_dports']:.0f} distinct destination ports on {f.get('src_peers', 0):.0f} internal addresses in one window ({f['src_sessions']:.0f} sessions, {f.get('src_denied', 0):.0f} denied); rule threshold {c['min_dports']} ports")
            c = R['repeated_denied']
            if f.get('src_denied', 0) >= c['min_denied'] and f.get('src_denied', 0) >= c['min_deny_ratio'] * f.get('src_sessions', 1):
                add(r, 'repeated_denied', 'repeated_denied_connections', 'inbound', f['src_denied'] / (5 * c['min_denied']),
                    {'denied': f['src_denied'], 'sessions': f['src_sessions']},
                    f"external source was denied {f['src_denied']:.0f} times of {f['src_sessions']:.0f} sessions in one window; rule threshold {c['min_denied']} and at least {c['min_deny_ratio']:.0%}")
            continue
        c = R['outbound_exfil_volume']
        if f.get('out_up', 0) >= c['min_bytes']:
            b = _lk(bl, r, 'out_up', cfg)
            z = robust_z(f['out_up'], b.median, b.mad, b.n, cfg.min_baseline_samples, 1e6) if b else None
            if z is not None and z >= c['min_z']:           # volume alone is not exfiltration: it must also be unusual for this asset
                add(r, 'outbound_exfil_volume', 'outbound_volume_anomaly', 'outbound', f['out_up'] / (10 * c['min_bytes']),
                    {'out_up_bytes': f['out_up'], 'destinations': f.get('out_peers'), 'sessions': f.get('out_sessions')},
                    f"asset sent {_fmt('bytes', f['out_up'])} to external destinations in one window, above the {_fmt('bytes', c['min_bytes'])} rule floor and unusual for this asset (z = {z:.1f})",
                    {'out_up': {'median': b.median, 'mad': b.mad, 'n': b.n, 'level': b.level}})
        c = R['new_external_destinations']
        if f.get('out_new_peers', 0) >= c['min_new'] and f.get('out_sessions', 0) >= c['min_sessions']:
            fire, chk, note, base = judge(r, 'out_new_peers', f['out_new_peers'], c['min_z'])
            if fire:
                add(r, 'new_external_destinations', 'new_external_destinations', 'outbound', f['out_new_peers'] / (4 * c['min_new']),
                    {'new_destinations': f['out_new_peers'], 'destinations': f.get('out_peers'), 'sessions': f['out_sessions']},
                    f"asset contacted {f['out_new_peers']:.0f} external addresses it had never contacted before in the retained history; rule threshold {c['min_new']}{note}. An unfamiliar address is not evidence of malice by itself", base, chk)
        c = R['outbound_fanout']
        if f.get('out_peers', 0) >= c['min_peers']:
            fire, chk, note, base = judge(r, 'out_peers', f['out_peers'], c['min_z'])
            if fire:
                add(r, 'outbound_fanout', 'outbound_fanout_anomaly', 'outbound', f['out_peers'] / (4 * c['min_peers']),
                    {'destinations': f['out_peers'], 'sessions': f.get('out_sessions')}, f"asset contacted {f['out_peers']:.0f} distinct external addresses in one window; rule threshold {c['min_peers']}{note}", base, chk)
        c = R['failed_outbound']
        if f.get('out_denied', 0) >= c['min_denied']:
            fire, chk, note, base = judge(r, 'out_denied', f['out_denied'], c['min_z'])
            if fire:
                add(r, 'failed_outbound', 'failed_outbound_connections', 'outbound', f['out_denied'] / (5 * c['min_denied']),
                    {'denied': f['out_denied'], 'sessions': f.get('out_sessions')}, f"{f['out_denied']:.0f} outbound sessions from this asset were denied in one window; rule threshold {c['min_denied']}{note}. Misconfiguration and scanning look alike here", base, chk)
        c = R['lateral_movement']
        if f.get('ewc_new_peers', 0) >= c['min_new_peers'] and f.get('ewc_dports', 0) >= c['min_dports']:
            fire, chk, note, base = judge(r, 'ewc_new_peers', f['ewc_new_peers'], c['min_z'])
            if fire:
                add(r, 'lateral_movement', 'lateral_movement_indicator', 'east_west', f['ewc_new_peers'] / (4 * c['min_new_peers']),
                    {'new_internal_peers': f['ewc_new_peers'], 'ports': f['ewc_dports'], 'peers': f.get('ewc_peers')},
                    f"asset opened sessions to {f['ewc_new_peers']:.0f} internal systems it had not contacted before, on {f['ewc_dports']:.0f} distinct ports; rule thresholds {c['min_new_peers']} / {c['min_dports']}{note}", base, chk)
        c = R['long_session']
        if f.get('out_max_elapsed', 0) >= c['min_elapsed_sec']:
            b = _lk(bl, r, 'out_max_elapsed', cfg)
            if b is not None and f['out_max_elapsed'] >= c['p95_multiple'] * max(b.p95, 1.0):
                add(r, 'long_session', 'long_session', 'outbound', 0.3, {'elapsed_sec': f['out_max_elapsed']},
                    f"an outbound session lasted {f['out_max_elapsed'] / 3600:.1f} h, over {c['p95_multiple']:g}x this asset's usual 95th percentile ({b.p95 / 3600:.1f} h)",
                    {'out_max_elapsed': {'p95': b.p95, 'n': b.n, 'level': b.level}})
    return out


def isolation(rows_by_pop, models, cfg):
    """models: pop -> Trained. Windows whose calibrated score reaches the alert percentile become findings."""
    out = []
    thr = cfg.if_alert_percentile / 100.0
    for pop, rows in rows_by_pop.items():
        t = models.get(pop)
        if t is None or not rows:
            continue
        X, kept, _ = M.vectorize(pop, rows)
        if not len(X):
            continue
        raw = M.raw_scores(t.model, X)
        pct = M.calibrate(t.quantiles, raw)
        for i, rs, p in zip(kept, raw, pct):
            if p < thr:
                continue
            r = rows[i]
            f = r['features']
            names = M.POPULATIONS[pop][1]
            # which features sit furthest above the training median, as the explanation (not a Shapley attribution)
            top = sorted(((f.get(n, 0.0), n) for n in names), reverse=True)[:3]
            direction = {'asset_out': 'outbound', 'asset_in': 'inbound', 'asset_ew': 'east_west', 'src_scan': 'inbound'}[pop]
            s, d, a = _sides(r['entity_type'], r['entity'], direction, f)
            cat = {'asset_out': 'outbound_behaviour_anomaly', 'asset_in': 'inbound_behaviour_anomaly', 'asset_ew': 'east_west_behaviour_anomaly', 'src_scan': 'external_source_behaviour_anomaly'}[pop]
            out.append(Finding('isolation_forest', cat, direction, r['entity_type'], r['entity'], int(r['window_start']), int(r['window_sec']), src_ip=s, dst_ip=d, asset=a,
                               model_name=pop, model_version=t.meta.get('version', ''), raw_score=float(rs), ml_percentile=float(p),
                               observed={n: v for v, n in top}, baseline={'train_windows': t.meta['n_samples'], 'trained_to': t.meta['trained_to']},
                               evidence=[f'unusual combination of {len(names)} features for the {pop} population: more unusual than {p:.2%} of {t.meta["n_samples"]:,} training windows (raw score {rs:.3f}); largest values: ' + ', '.join(f'{n}={v:,.0f}' for v, n in top)]))
    return out


def clustering_findings(rows_by_pop, models, cfg):
    """models: pop -> clustering Trained. Windows farther from every learned pattern than any training window was (with a margin). Bounded per run."""
    from . import clustering as CL
    if not cfg.cluster_enabled:
        return []
    out, base = [], cfg.if_alert_percentile / 100.0
    for pop, rows in rows_by_pop.items():
        t = models.get(pop)
        if t is None or not rows:
            continue
        raw, _, kept, near = CL.score(t, rows)
        names = M.POPULATIONS[pop][1]
        for i, rs, c in zip(kept, raw, near):
            if not CL.is_unusual(t, rs):
                continue
            st = CL.strength(t, rs)
            r = rows[i]; f = r['features']
            top = sorted(((f.get(n, 0.0), n) for n in names), reverse=True)[:3]
            direction = {'asset_out': 'outbound', 'asset_in': 'inbound', 'asset_ew': 'east_west', 'src_scan': 'inbound'}[pop]
            s, d, a = _sides(r['entity_type'], r['entity'], direction, f)
            cat = {'asset_out': 'outbound_behaviour_anomaly', 'asset_in': 'inbound_behaviour_anomaly', 'asset_ew': 'east_west_behaviour_anomaly', 'src_scan': 'external_source_behaviour_anomaly'}[pop]
            share = t.meta['cluster_fractions'][int(c)]
            out.append(Finding('clustering', cat, direction, r['entity_type'], r['entity'], int(r['window_start']), int(r['window_sec']), src_ip=s, dst_ip=d, asset=a,
                               model_name=t.pop, model_version=t.meta.get('version', ''), raw_score=float(rs), ml_percentile=base + (1 - base) * st,
                               observed={n: v for v, n in top}, baseline={'train_windows': t.meta['n_samples'], 'k': t.meta['params']['k'], 'nearest_cluster_share': share, 'trained_to': t.meta['trained_to'], 'distance_vs_max_training': round(float(rs) / max(t.quantiles[-1], 1e-9), 2)},
                               evidence=[f'fits none of the {t.meta["params"]["k"]} usual communication patterns learned for the {pop} population: {float(rs) / max(t.quantiles[-1], 1e-9):.1f}x farther from the nearest pattern (which covers {share:.1%} of training windows) than the farthest of {t.meta["n_samples"]:,} training windows; largest values: ' + ', '.join(f'{n}={v:,.0f}' for v, n in top)]))
    out.sort(key=lambda f: -(f.ml_percentile or 0))
    return out[:cfg.cluster_max_per_run]          # bounded volume: an untuned model can never flood the console
