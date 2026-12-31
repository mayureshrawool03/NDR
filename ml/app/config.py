"""Configuration from environment variables, validated at startup. Safe defaults; secrets only from the environment (Kubernetes Secrets)."""
from __future__ import annotations
import ipaddress, os, re
from dataclasses import dataclass, field

_IDENT = re.compile(r'^[A-Za-z0-9_.-]{1,64}$')


class ConfigError(ValueError):
    pass


def _ident(v: str, what: str) -> str:
    if not _IDENT.match(v):
        raise ConfigError(f'invalid {what}: {v!r}')
    return v


def _num(env, key, default, lo, hi, cast=float):
    raw = env.get(key)
    try:
        v = cast(raw) if raw not in (None, '') else default
    except ValueError:
        raise ConfigError(f'{key} must be a number, got {raw!r}')
    if not lo <= v <= hi:
        raise ConfigError(f'{key}={v} outside [{lo}, {hi}]')
    return v


def _list(env, key, default):
    raw = env.get(key)
    return [s.strip() for s in raw.split(',') if s.strip()] if raw else list(default)


@dataclass(frozen=True)
class Config:
    ch_url: str
    database: str
    traffic_table: str
    threat_table: str
    reader_user: str
    reader_password: str
    writer_user: str
    writer_password: str
    query_timeout_sec: int
    max_memory_bytes: int
    # --- direction classification ---
    external_zones: tuple
    internal_zones: tuple          # zones that are definitely inside (empty = anything not external)
    internal_cidrs: tuple          # fallback when a zone is missing
    # --- windows and incremental processing ---
    window_sec: int
    watermark_lag_sec: int         # flows are logged at session end; never score a window younger than this
    overlap_windows: int           # re-score this many windows each run (late arrivals); writes are idempotent
    max_windows_per_run: int
    score_interval_sec: int
    lookback_days: int
    baseline_holdout_sec: int      # baselines and training stop this far before 'now', so an event still unfolding is not learned as normal
    # --- baselines and statistics ---
    min_baseline_samples: int
    min_baseline_days: float
    z_threshold: float
    z_max: float
    # --- isolation forest ---
    if_n_estimators: int
    if_contamination: float
    if_min_train_samples: int
    if_max_train_samples: int
    if_random_state: int
    if_alert_percentile: float     # calibrated score above this percentile of training scores counts as an ML anomaly
    model_dir: str
    # --- rules (see rules.py) ---
    rules: dict = field(default_factory=dict)
    campaign: dict = field(default_factory=dict)
    supervised: dict = field(default_factory=dict)       # LabelGates overrides (see supervised.py)
    firewall_floor: dict = field(default_factory=dict)
    campaign_interval_sec: int = 600
    mitigated_cap: str = 'high'      # firewall-reset attempts with no sign the target answered are not raised above this
    src_if_percentile: float = 99.9
    src_if_max_per_run: int = 20
    cluster_enabled: bool = True
    http_table: str = ''           # application-layer telemetry; empty = not ingested (detectors stay off)
    dns_table: str = ''
    auth_table: str = ''
    cluster_max_per_run: int = 20
    # --- scoring ---
    weights: dict = field(default_factory=dict)
    severity_cuts: tuple = (20.0, 40.0, 60.0, 80.0)   # info < 20 <= low < 40 <= medium < 60 <= high < 80 <= critical
    uncorroborated_cap: str = 'medium'
    suppression_sec: int = 6 * 3600
    asset_criticality: dict = field(default_factory=dict)
    # --- service ---
    health_port: int = 8080
    log_level: str = 'INFO'

    @staticmethod
    def from_env(env=None) -> 'Config':
        env = os.environ if env is None else env
        url = (env.get('CH_URL') or '').rstrip('/')
        if not url.startswith(('http://', 'https://')):
            raise ConfigError('CH_URL must be an http(s) URL')
        cidrs = _list(env, 'NDR_ML_INTERNAL_CIDRS', ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'])
        for c in cidrs:
            try:
                ipaddress.ip_network(c)
            except ValueError:
                raise ConfigError(f'invalid CIDR in NDR_ML_INTERNAL_CIDRS: {c!r}')
        for k in ('CH_ML_READER_USER', 'CH_ML_READER_PASSWORD', 'CH_ML_WRITER_USER', 'CH_ML_WRITER_PASSWORD'):
            if not env.get(k):
                raise ConfigError(f'{k} is required (separate reader and writer identities; the default account is not accepted)')
        if env.get('CH_ML_READER_USER') == 'default' or env.get('CH_ML_WRITER_USER') == 'default':
            raise ConfigError('the ClickHouse default account must not be used by the ML service')
        c = Config(
            ch_url=url,
            database=_ident(env.get('CH_DATABASE', 'network-logs'), 'CH_DATABASE'),
            traffic_table=_ident(env.get('CH_TABLE', 'traffic_logs'), 'CH_TABLE'),
            threat_table=_ident(env.get('CH_THREAT_TABLE', 'threat_logs'), 'CH_THREAT_TABLE'),
            reader_user=env['CH_ML_READER_USER'], reader_password=env['CH_ML_READER_PASSWORD'],
            writer_user=env['CH_ML_WRITER_USER'], writer_password=env['CH_ML_WRITER_PASSWORD'],
            query_timeout_sec=_num(env, 'NDR_ML_QUERY_TIMEOUT_SEC', 60, 1, 300, int),
            max_memory_bytes=_num(env, 'NDR_ML_MAX_MEMORY_BYTES', 3_000_000_000, 100_000_000, 8_000_000_000, int),
            external_zones=tuple(_list(env, 'NDR_EXTERNAL_ZONES', ['WAN'])),
            internal_zones=tuple(_list(env, 'NDR_ML_INTERNAL_ZONES', [])),
            internal_cidrs=tuple(cidrs),
            window_sec=_num(env, 'NDR_ML_WINDOW_SEC', 300, 60, 3600, int),
            watermark_lag_sec=_num(env, 'NDR_ML_WATERMARK_LAG_SEC', 600, 0, 7200, int),
            overlap_windows=_num(env, 'NDR_ML_OVERLAP_WINDOWS', 2, 0, 24, int),
            max_windows_per_run=_num(env, 'NDR_ML_MAX_WINDOWS_PER_RUN', 12, 1, 288, int),
            score_interval_sec=_num(env, 'NDR_ML_SCORE_INTERVAL_SEC', 60, 10, 3600, int),
            lookback_days=_num(env, 'NDR_ML_LOOKBACK_DAYS', 14, 1, 90, int),
            baseline_holdout_sec=_num(env, 'NDR_ML_BASELINE_HOLDOUT_SEC', 7200, 0, 86400, int),
            min_baseline_samples=_num(env, 'NDR_ML_MIN_BASELINE_SAMPLES', 24, 5, 10_000, int),
            min_baseline_days=_num(env, 'NDR_ML_MIN_BASELINE_DAYS', 2.0, 0.25, 90, float),
            z_threshold=_num(env, 'NDR_ML_Z_THRESHOLD', 6.0, 2.0, 50, float),
            z_max=_num(env, 'NDR_ML_Z_MAX', 30.0, 3.0, 500, float),
            if_n_estimators=_num(env, 'NDR_ML_IF_TREES', 200, 20, 2000, int),
            if_contamination=_num(env, 'NDR_ML_IF_CONTAMINATION', 0.005, 0.0005, 0.2, float),
            if_min_train_samples=_num(env, 'NDR_ML_IF_MIN_SAMPLES', 2000, 100, 10_000_000, int),
            if_max_train_samples=_num(env, 'NDR_ML_IF_MAX_SAMPLES', 200_000, 1000, 5_000_000, int),
            if_random_state=_num(env, 'NDR_ML_IF_SEED', 42, 0, 2**31 - 1, int),
            if_alert_percentile=_num(env, 'NDR_ML_IF_ALERT_PERCENTILE', 99.5, 90, 100, float),
            model_dir=env.get('NDR_ML_MODEL_DIR', '/var/lib/ndr-ml/models'),
            rules=dict(DEFAULT_RULES),
            campaign=dict(DEFAULT_CAMPAIGN),
            firewall_floor=dict(DEFAULT_FIREWALL_FLOOR),
            mitigated_cap=env.get('NDR_ML_MITIGATED_CAP', 'high'),
            campaign_interval_sec=_num(env, 'NDR_ML_CAMPAIGN_INTERVAL_SEC', 600, 60, 86400, int),
            src_if_percentile=_num(env, 'NDR_ML_SRC_IF_PERCENTILE', 99.9, 95, 100, float),
            src_if_max_per_run=_num(env, 'NDR_ML_SRC_IF_MAX_PER_RUN', 20, 1, 500, int),
            http_table=_ident(env['NDR_ML_HTTP_TABLE'], 'NDR_ML_HTTP_TABLE') if env.get('NDR_ML_HTTP_TABLE') else '',
            dns_table=_ident(env['NDR_ML_DNS_TABLE'], 'NDR_ML_DNS_TABLE') if env.get('NDR_ML_DNS_TABLE') else '',
            auth_table=_ident(env['NDR_ML_AUTH_TABLE'], 'NDR_ML_AUTH_TABLE') if env.get('NDR_ML_AUTH_TABLE') else '',
            cluster_enabled=env.get('NDR_ML_CLUSTER_ENABLED', '1') != '0',
            cluster_max_per_run=_num(env, 'NDR_ML_CLUSTER_MAX_PER_RUN', 20, 1, 500, int),
            weights=dict(DEFAULT_WEIGHTS),
            supervised={'min_total': _num(env, 'NDR_ML_SUP_MIN_TOTAL', 120, 20, 1_000_000, int), 'min_per_class': _num(env, 'NDR_ML_SUP_MIN_PER_CLASS', 30, 5, 100_000, int),
                        'min_holdout_per_class': _num(env, 'NDR_ML_SUP_MIN_HOLDOUT', 8, 3, 100_000, int), 'min_macro_f1': _num(env, 'NDR_ML_SUP_MIN_F1', 0.6, 0.3, 1.0, float),
                        'min_precision': _num(env, 'NDR_ML_SUP_MIN_PRECISION', 0.6, 0.3, 1.0, float), 'min_confidence': _num(env, 'NDR_ML_SUP_MIN_CONFIDENCE', 0.6, 0.34, 1.0, float)},
            suppression_sec=_num(env, 'NDR_ML_SUPPRESSION_SEC', 6 * 3600, 60, 7 * 86400, int),
            health_port=_num(env, 'NDR_ML_HEALTH_PORT', 8080, 1, 65535, int),
            log_level=env.get('NDR_ML_LOG_LEVEL', 'INFO').upper(),
        )
        if c.window_sec % 60:
            raise ConfigError('NDR_ML_WINDOW_SEC must be a multiple of 60')
        return c


# Deterministic rules: thresholds are configuration, not universal truths. Each rule also needs its fields to exist and its window to hold
# at least `min_sessions` sessions. Version the set whenever a value or the logic changes.
RULESET_VERSION = '2026.10.3'
DEFAULT_RULES = {
    'port_scan': {'min_dports': 40, 'min_sessions': 40},
    'repeated_denied': {'min_denied': 100, 'min_deny_ratio': 0.5},
    'outbound_exfil_volume': {'min_bytes': 500 * 1024**2, 'min_z': 6.0},
    'new_external_destinations': {'min_new': 25, 'min_sessions': 25, 'min_z': 4.0},
    'outbound_fanout': {'min_peers': 200, 'min_z': 4.0},
    'lateral_movement': {'min_new_peers': 10, 'min_dports': 5, 'min_z': 4.0},
    'failed_outbound': {'min_denied': 100, 'min_z': 4.0},
    'long_session': {'min_elapsed_sec': 6 * 3600, 'p95_multiple': 3.0},
    'beaconing': {'min_events': 12, 'max_cv': 0.25, 'min_span_sec': 3600},
    'sensitive_service_attempts': {'min_sessions': 30},
    'web_sensitive_paths': {'min_requests': 5},
    'web_traversal': {'min_requests': 3},
    'web_sqli': {'min_requests': 3},
    'web_xss': {'min_requests': 3},
    'web_error_rate': {'min_requests': 50},
    'web_auth_abuse': {'min_failures': 10},
    'web_request_rate': {'min_requests': 600},
    'dns_query_rate': {'min_queries': 600},
    'dns_tunneling': {'min_unique_subdomains': 40},
    'dns_nxdomain': {'min_queries': 50},
    'auth_bruteforce': {'min_failures': 10},
    'auth_spraying': {'min_accounts': 5},
    'auth_distributed': {'min_sources': 5},
    'auth_success_after_failures': {'min_failures': 5},
}
# Maximum contribution of each evidence type (0..1). Each component is first normalised to 0..1, scaled by its weight, and the contributions are combined
# as independent evidence: risk = 100 * (1 - prod(1 - weight_i * component_i)). Unavailable components contribute nothing and are listed as unavailable.
DEFAULT_WEIGHTS = {'statistical': 0.45, 'ml': 0.35, 'rule': 0.55, 'threat_intel': 0.60, 'repeat': 0.10, 'correlation': 0.20, 'firewall': 0.60}

# Campaign / threat correlation thresholds. Everything is a window over `horizon_sec` of real events; none of these is a universal truth.
DEFAULT_CAMPAIGN = {
    'horizon_sec': 24 * 3600,
    'repeat_window_sec': 3600, 'repeated_exploit_min': 5,        # high/critical threat events from one source inside one hour
    'family_repeat_min': 3,                                      # repeated rce / command-injection indicators from one source
    'multi_signature_min': 3, 'multi_family_min': 2,             # distinct signatures (or families) from one source against one destination
    'many_targets_min': 3, 'many_ports_min': 3,                  # threat events spanning this many destinations / ports
    'slow_scan_targets': 15,                                     # distinct internal targets contacted over the horizon, however thin per window (measured: 126 of 77 k sources reach 8, 15 reach 20)
    'slow_scan_targets_with_threat': 5,                          # the same, when the source also tripped firewall signatures
    'persistent_hours': 4, 'persistent_span_sec': 6 * 3600,
    'repeated_denied_min': 20,
    'distributed_sources_min': 10,                               # distinct external sources with threat events against one asset (3 fired on ~24 assets/day of ordinary internet background)
    'same_application_min': 50,
    'responded_bytes': 10_000,                                   # server bytes returned in a session that carried a signature: evidence the target answered
    'max_candidates': 1000,
}
# Original firewall severity is preserved; the computed severity is never lower than this floor (a critical signature is not downgraded because behaviour looks normal).
# A critical/high signature that was only ALERTED (the session continued) is floored higher than one the firewall reset.
DEFAULT_FIREWALL_FLOOR = {
    'reset': {'critical': 'high', 'high': 'medium', 'medium': 'low', 'low': 'informational', 'informational': 'informational'},
    'detected_not_blocked': {'critical': 'critical', 'high': 'high', 'medium': 'medium', 'low': 'low', 'informational': 'informational'},
}
