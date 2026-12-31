"""Pipeline orchestration. Reads traffic with the READER identity; reads and writes ML tables with the WRITER identity. Never writes anywhere else."""
from __future__ import annotations
import json, logging, time
from datetime import datetime, timezone

from . import rules_admin as RA, sensitive as SENS
from . import applayer as AL, classify_ops as CO, supervised as SV, baseline as B, beacon, clustering as CL, campaign as CP, features as F, findings as FD, model as M, scoring as S, threats as TH
from .baseline import BaselineSet
from .chclient import ChClient, ChError
from .config import Config
from .direction import DirectionPolicy

log = logging.getLogger('ndr_ml.engine')
DT = '%Y-%m-%d %H:%M:%S'


def fmt(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime(DT)


def epoch(s):
    return int(datetime.strptime(s, DT).replace(tzinfo=timezone.utc).timestamp()) if isinstance(s, str) else int(s)


def arr(xs):
    """ClickHouse query-parameter syntax for Array(String)."""
    return '[' + ','.join("'" + str(x).replace('\\', '\\\\').replace("'", "\\'") + "'" for x in xs) + ']'


class Engine:
    def __init__(self, cfg: Config, reader: ChClient = None, writer: ChClient = None):
        self.cfg = self.base_cfg = cfg
        self.disabled_rules, self.allowlist, self.admin_loaded_at = set(), RA.Allowlist([]), 0.0
        self.reader = reader or ChClient(cfg.ch_url, cfg.reader_user, cfg.reader_password, cfg.database, cfg.query_timeout_sec, cfg.max_memory_bytes, readonly=True, role='reader')
        self.writer = writer or ChClient(cfg.ch_url, cfg.writer_user, cfg.writer_password, cfg.database, cfg.query_timeout_sec, cfg.max_memory_bytes, role='writer')
        self.policy = DirectionPolicy(cfg.external_zones, cfg.internal_zones, cfg.internal_cidrs)
        self.ext = F.Extractor(cfg.database, cfg.traffic_table, self.policy, cfg.window_sec)
        self.store = M.ModelStore(self.writer, cfg.database, cfg.model_dir)
        self.models, self.model_rows, self.models_loaded_at = {}, {}, 0.0
        self.cluster_models, self.classifier = {}, None
        self._tel, self._tel_at = {}, 0.0
        self.metrics = {'lag_sec': None, 'last_success_ts': None, 'last_duration_ms': None, 'runs_ok': 0, 'runs_failed': 0, 'detections_written': 0, 'last_error': '', 'missing_models': [], 'campaign_error': '', 'campaign_detections': 0, 'rules_error': '', 'rules_overridden': 0, 'rules_disabled': 0, 'allowlist_entries': 0, 'threat_events_invalid': 0}

    # ------------------------------------------------------------------ state
    def get_state(self, comp, key):
        r = self.writer.query(f'SELECT v FROM `{self.cfg.database}`.ndr_ml_state FINAL WHERE component = {{c:String}} AND k = {{k:String}}', {'c': comp, 'k': key})
        return r[0]['v'] if r else None

    def set_state(self, comp, key, val):
        self.writer.insert('ndr_ml_state', [{'component': comp, 'k': key, 'v': str(val)}])

    def check_schema(self):
        have = {r['name'] for r in self.reader.query('SELECT name FROM system.columns WHERE database = {d:String} AND table = {t:String}', {'d': self.cfg.database, 't': self.cfg.traffic_table})}
        missing = [c for c in F.REQUIRED_COLUMNS if c not in have]
        if missing:
            raise ChError(f'traffic table is missing required columns: {missing}; the affected features are unsupported')
        return sorted(have)

    # --------------------------------------------------------------- extract
    def extract(self, t0, t1):
        p = {'t0': fmt(t0), 't1': fmt(t1)}
        ws = self.cfg.window_sec
        rows = self.reader.query(self.ext.window_sql(), p)
        for r in rows:
            r['window_start'] = epoch(r['window_start'])
        feats = F.pivot(rows, ws)
        glob = self.reader.query(self.ext.global_sql(), p)
        for r in glob:
            r['window_start'] = epoch(r['window_start'])
        pairs = self.reader.query(self.ext.pairs_sql(), p)
        if pairs:
            self.writer.insert('ndr_ml_relationships', pairs)         # first_seen = min, last_seen = max, sums: idempotent on re-run
        new = self.writer.query(F.new_peers_sql(self.cfg.database, ws), p)
        for n in new:
            n['window_start'] = epoch(n['window_start'])
        F.attach_new_peers(feats, new)
        return feats + F.global_rows(glob, ws), len(pairs)

    # ------------------------------------------------------------ threat events
    def ingest_threats(self, t0, t1):
        """Normalise the firewall threat events of [t0, t1) and store them with their joined traffic session. The original threat_logs rows are never touched. Idempotent."""
        sql = TH.ingest_sql(self.cfg.database, self.cfg.threat_table, self.cfg.traffic_table, self.policy.direction_sql())
        rows = self.reader.query(sql, {'t0': fmt(t0), 't1': fmt(t1), 'join_after': 3600})
        out = []
        for r in rows:
            n = TH.normalise(r)
            n['day'] = datetime.fromtimestamp(n['event_time'], timezone.utc).date().isoformat()
            out.append(n)
        for i in range(0, len(out), 5000):
            self.writer.insert('ndr_ml_threat_events', out[i:i + 5000])
        self.metrics['threat_events_invalid'] = sum(1 for n in out if not n['severity_valid'])
        return out

    def attach_threat_features(self, feats, events):
        ws = self.cfg.window_sec
        idx = {(f['window_start'], f['entity_type'], f['entity']): f for f in feats}
        def row(w, et, ent):
            k = (w, et, ent)
            if k not in idx:
                idx[k] = {'window_start': w, 'window_sec': ws, 'entity_type': et, 'entity': ent, 'schema_version': F.SCHEMA_VERSION, 'features': {}}
                feats.append(idx[k])
            return idx[k]['features']
        for e in events:
            if e['direction'] != 'inbound' or not e['severity_valid']:
                continue
            w = e['event_time'] - e['event_time'] % ws
            for f, key in ((row(w, 'asset', e['asset']), 'in_thr_'), (row(w, 'src', e['src_ip']), 'src_thr_')):
                f[key + 'events'] = f.get(key + 'events', 0.0) + 1
                if e['severity'] in ('high', 'critical'):
                    f[key + 'high'] = f.get(key + 'high', 0.0) + 1
                if e['severity'] == 'critical':
                    f[key + 'crit'] = f.get(key + 'crit', 0.0) + 1

    # ----------------------------------------------------------- campaign layer
    def campaign_inputs(self, t0, t1):
        db, C = self.cfg.database, self.cfg.campaign
        p = {'t0': fmt(t0), 't1': fmt(t1)}
        W = self.writer.query
        tsrc = W(CP.threat_src_sql(db), {**p, 'resp': C['responded_bytes']})
        thourly = {r['src_ip']: r for r in W(CP.threat_hourly_sql(db), p)}
        pairs = W(CP.threat_pair_sql(db), {**p, 'min_sigs': C['multi_signature_min'], 'min_fams': C['multi_family_min'] + 1})
        assets = W(CP.threat_asset_sql(db), {**p, 'min_srcs': C['distributed_sources_min']})
        apps = W(CP.threat_app_sql(db), {**p, 'min_ev': C['same_application_min']})
        tsrcs = [r['src_ip'] for r in tsrc][:C['max_candidates']]
        traffic = {}
        for r in self.reader.query(CP.traffic_profile_sql(db, self.cfg.traffic_table, self.policy.direction_sql(), F.SERVER_ASSET_SQL),
                                   {**p, 'threat_srcs': arr(tsrcs), 'scan_targets': C['slow_scan_targets'], 'min_denied': C['repeated_denied_min'], 'persist_hours': C['persistent_hours'], 'max_cand': C['max_candidates']}):
            traffic[r['src_ip']] = r
        cand = sorted(set(traffic) | set(tsrcs))[:C['max_candidates']]
        hourly = {}
        if traffic:
            for r in self.reader.query(CP.traffic_hourly_sql(db, self.cfg.traffic_table, self.policy.direction_sql()), {**p, 'srcs': arr(sorted(traffic))}):
                hourly.setdefault(r['src_ip'], []).append(r)
        refs, sigs = {}, {}
        if tsrcs:
            for r in W(CP.threat_refs_sql(db), {**p, 'srcs': arr(tsrcs)}):
                refs.setdefault(r['src_ip'], []).append(r)
            for r in W(CP.threat_sigs_sql(db), {**p, 'srcs': arr(tsrcs)}):
                sigs.setdefault(r['src_ip'], []).append(r)
        return {'threat_src': tsrc, 'threat_hourly': thourly, 'threat_pair': pairs, 'threat_asset': assets, 'threat_app': apps, 'traffic': traffic, 'traffic_hourly': hourly, 'refs': refs, 'sigs': sigs}

    def campaign(self, asof, dry_run=False):
        """Correlate threat events and traffic per source over the rolling horizon ending at `asof`. Returns (findings, details, detections)."""
        self.refresh_admin()
        t1 = int(asof)
        t0 = t1 - self.cfg.campaign['horizon_sec']
        inputs = self.campaign_inputs(t0, t1)
        fs, details = CP.evaluate(inputs, self.cfg)
        fs = self.drop_disabled(fs)
        dets, invs = self.persist(fs, int(time.time()), dry_run, details_by_entity=details)
        return fs, details, dets

    # -------------------------------------------------------------- detection
    def load_baselines(self, rows, t0):
        ents = sorted({r['entity'] for r in rows if r['entity_type'] != 'global'} | {B.POPULATION})
        if len(ents) <= 1:
            return BaselineSet()
        out = self.writer.query(f'SELECT * FROM `{self.cfg.database}`.ndr_ml_baselines FINAL WHERE window_sec = {{w:UInt32}} AND entity IN {{e:Array(String)}}',
                                {'w': self.cfg.window_sec, 'e': arr(ents)})
        return BaselineSet(out)

    def refresh_models(self, force=False):
        if not force and time.time() - self.models_loaded_at < 300:
            return
        missing = []
        for pop in M.POPULATIONS:
            try:
                got = self.store.load_active(pop)
            except ChError as e:
                raise
            if got is None:
                self.models.pop(pop, None); missing.append(pop)
            else:
                t, row = got
                t.meta['version'] = row['version']
                self.models[pop] = t
        self.metrics['missing_models'] = missing
        for pop in M.POPULATIONS:                       # clustering is optional corroboration: a missing model never degrades readiness
            try:
                got = self.store.load_active(CL.name(pop))
            except ChError:
                raise
            if got is None:
                self.cluster_models.pop(pop, None)
            else:
                got[0].meta['version'] = got[1]['version']
                self.cluster_models[pop] = got[0]
        got = self.store.load_active(SV.MODEL_NAME)
        self.classifier = None
        if got is not None:
            self.classifier = SV.from_stored(got[0]); self.classifier.meta['version'] = got[1]['version']
        self.models_loaded_at = time.time()

    def telemetry_status(self, ttl=300):
        """Which optional application-layer sources (HTTP, DNS, authentication) are configured AND have the documented columns. Cached; stored for the console."""
        if time.time() - self._tel_at < ttl:
            return self._tel
        try:
            self._tel = AL.availability(self.reader, self.cfg)
        except ChError as e:
            self._tel = {k: {'status': 'unreadable', 'table': '', 'missing': [], 'error': str(e)[:150]} for k in AL.CONTRACTS}
        self._tel_at = time.time()
        try:
            self.set_state('telemetry', 'status', json.dumps(self._tel))
        except ChError:
            pass
        return self._tel

    def threat_hits(self, fs):
        ips = sorted({ip for f in fs for ip in (f.src_ip, f.dst_ip, f.entity) if ip})
        if not ips:
            return {}
        t = self.cfg.threat_table
        rows = self.reader.query(
            f'SELECT ip, count() AS n FROM (SELECT src_ip AS ip FROM `{self.cfg.database}`.`{t}` WHERE event_time >= now() - INTERVAL 1 DAY AND src_ip IN {{i:Array(String)}} '
            f'UNION ALL SELECT dst_ip AS ip FROM `{self.cfg.database}`.`{t}` WHERE event_time >= now() - INTERVAL 1 DAY AND dst_ip IN {{i:Array(String)}}) GROUP BY ip', {'i': arr(ips)})
        hits = {r['ip']: int(r['n']) for r in rows}
        return {e: hits.get(e, 0) for e in ips}

    def refresh_admin(self, force=False, ttl=60):
        """Administrator rule tuning (thresholds, enable/disable, allow-list) from ClickHouse, validated again here. If the tables are missing or unreadable the
        defaults stay in force and the problem is reported on the metrics: tuning can never silently disable detection."""
        if not force and time.time() - self.admin_loaded_at < ttl:
            return
        self.admin_loaded_at = time.time()
        db = self.cfg.database
        try:
            ov = self.writer.query(f'SELECT rule_id, enabled, params FROM `{db}`.ndr_ml_rule_overrides FINAL')
            al = self.writer.query(f"SELECT allow_id, rule_id, entity_type, entity, toUnixTimestamp(expires_at) AS expires_at, deleted FROM `{db}`.ndr_ml_allowlist FINAL WHERE deleted = 0 LIMIT 5000")
        except ChError as e:
            self.cfg, self.disabled_rules, self.allowlist = self.base_cfg, set(), RA.Allowlist([])
            self.metrics['rules_error'] = f'rule tuning unavailable, defaults in force: {str(e)[:200]}'
            return
        cfg, disabled, errors = RA.effective(self.base_cfg, ov)
        self.cfg, self.disabled_rules, self.allowlist = cfg, disabled, RA.Allowlist(al)
        self.metrics.update(rules_error='; '.join(errors)[:300], rules_overridden=len([1 for r in ov if r.get('params') not in (None, '', '{}')]), rules_disabled=len(disabled), allowlist_entries=len(self.allowlist.entries))

    def drop_disabled(self, fs):
        return [f for f in fs if f.rule_id not in self.disabled_rules] if self.disabled_rules else fs

    def detect(self, feats, t0, run_beacon=False):
        self.refresh_admin()
        bl = self.load_baselines(feats, t0)
        self.refresh_models()
        scored = [r for r in feats if r['entity_type'] != 'global']
        by_pop = {pop: [r for r in scored if r['entity_type'] == M.ENTITY_TYPE[pop]] for pop in M.POPULATIONS}
        fs = FD.statistical(scored, bl, self.cfg) + FD.rules(scored, self.cfg, bl) + FD.isolation(by_pop, self.models, self.cfg) + FD.clustering_findings(by_pop, self.cluster_models, self.cfg)
        ws = self.cfg.window_sec
        t1 = max([int(r['window_start']) for r in scored] + [t0]) + ws
        rows = self.reader.query(SENS.sql(self.cfg.database, self.cfg.traffic_table, self.policy.direction_sql(), F.SERVER_ASSET_SQL, ws),
                                 {'t0': fmt(t0), 't1': fmt(t1), 'min_sessions': self.cfg.rules[SENS.RULE_ID]['min_sessions'], 'limit': 500})
        fs += SENS.analyse(rows, self.cfg, ws)
        fs += AL.run(self, t0, t1)             # HTTP / DNS / authentication detectors: only for sources that are ingested
        if run_beacon:
            c = self.cfg.rules['beaconing']
            span = max(3600, c['min_span_sec'])
            rows = self.reader.query(beacon.CANDIDATES_SQL.format(db=self.cfg.database, table=self.cfg.traffic_table, direction_sql=self.policy.direction_sql()),
                                     {'t0': fmt(t0 - span), 't1': fmt(t0 + self.cfg.window_sec), 'min_events': c['min_events'], 'limit': 200})
            fs += beacon.analyse(rows, self.cfg, self.cfg.window_sec)
        return self.drop_disabled(fs), bl

    def persist(self, fs, now_ts, dry_run=False, details_by_entity=None):
        if not fs:
            return [], []
        ids = sorted({S.detection_id(f.category, f.entity_type, f.entity, f.window_start, self.cfg.suppression_sec) for f in fs})
        old = self.writer.query(f'SELECT * FROM `{self.cfg.database}`.ndr_ml_detections FINAL WHERE detection_id IN {{i:Array(String)}} AND day >= today() - 400', {'i': arr(ids)})
        existing = {r['detection_id']: r for r in old}
        ents = sorted({f.entity for f in fs})
        recent = self.writer.query(f'SELECT entity_type, entity, argMin(investigation_id, first_seen) AS inv FROM `{self.cfg.database}`.ndr_ml_detections FINAL WHERE entity IN {{e:Array(String)}} '
                                   f'AND day >= today() - 3 AND last_seen >= now() - INTERVAL 48 HOUR AND investigation_id != \'\' GROUP BY entity_type, entity', {'e': arr(ents)})
        entity_incidents = {(r['entity_type'], r['entity']): r['inv'] for r in recent if r.get('inv')}
        recent_det = self.writer.query(f'SELECT category, entity_type, entity, argMin(detection_id, first_seen) AS did FROM `{self.cfg.database}`.ndr_ml_detections FINAL WHERE entity IN {{e:Array(String)}} '
                                       f'AND day >= today() - 3 AND last_seen >= now() - INTERVAL {int(self.cfg.suppression_sec)} SECOND GROUP BY category, entity_type, entity', {'e': arr(ents)})
        recent_ids = {(r['category'], r['entity_type'], r['entity']): r['did'] for r in recent_det if r.get('did')}
        for r in self.writer.query(f'SELECT * FROM `{self.cfg.database}`.ndr_ml_detections FINAL WHERE detection_id IN {{i:Array(String)}} AND day >= today() - 400', {'i': arr(sorted(set(recent_ids.values()) - set(existing)))}) if recent_ids else []:
            existing[r['detection_id']] = r
        dets, invs = S.merge(fs, existing, self.cfg, now_ts, self.threat_hits(fs), entity_incidents=entity_incidents, recent_ids=recent_ids)
        self.apply_feedback(dets)
        if invs:
            old_inv = {r['investigation_id']: r for r in self.writer.query(f'SELECT * FROM `{self.cfg.database}`.ndr_ml_investigations FINAL WHERE investigation_id IN {{i:Array(String)}} AND day >= today() - 400',
                                                                           {'i': arr(sorted(i['investigation_id'] for i in invs))})}
            invs = [S.merge_incident(i, old_inv.get(i['investigation_id'])) for i in invs]
            for inv in invs:
                d = (details_by_entity or {}).get(inv['key_value'])
                inv['details'] = json.dumps(d, default=str) if d else (old_inv.get(inv['investigation_id'], {}).get('details') or '{}')
        if not dry_run:
            self.writer.insert('ndr_ml_detections', dets)
            self.writer.insert('ndr_ml_investigations', invs)
        return dets, invs

    def active_suppressions(self):
        """(entity, category) pairs an analyst marked false positive / benign within an unexpired scope. A scope is never a permanent allow-list for an address."""
        rows = self.writer.query(f"SELECT scope FROM `{self.cfg.database}`.ndr_ml_feedback WHERE action IN ('false_positive','benign_anomaly') AND (expires_at IS NULL OR expires_at > now()) LIMIT 5000")
        out = set()
        for r in rows:
            try:
                sc = json.loads(r['scope'])
                if sc.get('entity') and sc.get('category'):
                    out.add((sc['entity'], sc['category']))
            except (ValueError, TypeError):
                continue
        return out

    def apply_feedback(self, dets):
        if not dets:
            return
        sup = self.active_suppressions()
        for d in dets:
            if (d['entity'], d['category']) in sup or self.allowlist.match(d):
                d['status'] = 'suppressed'          # kept with its evidence; it is simply not escalated or notified

    def measure_drift(self, hours=24):
        """Per population: drift of the last `hours` of stored features against the active model's training distribution. Stored as state drift.latest."""
        end = int(time.time()); out = {}
        self.refresh_models(force=True)
        for pop, t in self.models.items():
            rows = self._training_rows_range(pop, end - hours * 3600, end)
            d = M.drift(t, rows)
            if d:
                out[pop] = d
        worst = max(out.values(), key=lambda x: x['psi_max'], default=None)
        payload = {'measured_at': end, 'hours': hours, 'populations': out, 'psi_max': worst['psi_max'] if worst else None, 'level': worst['level'] if worst else None,
                   'worst_features': worst['worst_features'] if worst else [], 'n': worst['n'] if worst else 0}
        self.set_state('drift', 'latest', json.dumps(payload))
        return payload

    def _training_rows_range(self, pop, t0, t1):
        q = (f'SELECT toUInt32(window_start) AS window_start, features FROM `{self.cfg.database}`.ndr_ml_features FINAL WHERE entity_type = {{et:String}} AND window_sec = {{w:UInt32}} '
             f"AND window_start >= {{t0:DateTime('UTC')}} AND window_start < {{t1:DateTime('UTC')}} AND mapContains(features, {{g:String}}) LIMIT 200000")
        return self.writer.query(q, {'et': M.ENTITY_TYPE[pop], 'w': self.cfg.window_sec, 't0': fmt(t0), 't1': fmt(t1), 'g': M.POPULATIONS[pop][0]})

    # --------------------------------------------------------------- one run
    def score_range(self, t0, t1, dry_run=False, run_beacon=False):
        started = time.time()
        feats, npairs = self.extract(t0, t1)
        tev = self.ingest_threats(t0, t1) if not dry_run else []
        self.attach_threat_features(feats, tev)
        if not dry_run:
            self.writer.insert('ndr_ml_features', [{**f, 'window_start': f['window_start']} for f in feats])
        fs, _ = self.detect(feats, t0, run_beacon)
        dets, invs = self.persist(fs, int(time.time()), dry_run)
        if not dry_run:
            try:
                CO.classify_detections(self, dets, feats)
            except Exception:                                   # an optional opinion must never stop scoring
                log.exception('supervised classification failed')
        return {'windows_from': t0, 'windows_to': t1, 'feature_rows': len(feats), 'pairs': npairs, 'findings': len(fs), 'detections': len(dets),
                'investigations': len(invs), 'duration_ms': int((time.time() - started) * 1000)}, dets

    def step(self, now=None):
        """One incremental pass. Scores complete windows older than the watermark lag, re-scoring `overlap_windows` for late arrivals (idempotent)."""
        cfg, ws = self.cfg, self.cfg.window_sec
        now = int(now or time.time())
        wm = self.get_state('score', 'watermark')
        if wm is None:
            raise NotBootstrapped('no checkpoint: run backfill (features + relationships + baselines + training) first; the service will not guess a start time')
        wm = int(wm)
        end = ((now - cfg.watermark_lag_sec) // ws) * ws
        start = max(0, wm - cfg.overlap_windows * ws)
        end = min(end, start + cfg.max_windows_per_run * ws)
        self.metrics['lag_sec'] = now - end
        if end <= wm:
            return None
        run_started = time.time()
        err = ''
        try:
            res, _ = self.score_range(start, end, run_beacon=((end // ws) % 12 == 0))
            self.set_state('score', 'watermark', end)
            self.maybe_campaign(end)
            self.metrics.update(last_success_ts=int(time.time()), last_duration_ms=res['duration_ms'], last_error='')
            self.metrics['runs_ok'] += 1
            self.metrics['detections_written'] += res['detections']
            self.set_state('score', 'last_success', int(time.time()))
            ok = 1
        except Exception as e:                      # reported, never swallowed: health exposes it and the watermark does not advance
            err, ok, res = str(e)[:500], 0, {'feature_rows': 0, 'pairs': 0, 'detections': 0, 'duration_ms': 0}
            self.metrics['runs_failed'] += 1
            self.metrics['last_error'] = err
            log.exception('scoring run failed')
        try:
            self.writer.insert('ndr_ml_runs', [{'started_at': datetime.fromtimestamp(run_started, timezone.utc).strftime(DT + '.000'), 'finished_at': datetime.now(timezone.utc).strftime(DT + '.000'),
                                                'kind': 'score', 'ok': ok, 'window_from': start, 'window_to': end, 'rows_read': res['feature_rows'], 'entities': res['feature_rows'],
                                                'detections': res['detections'], 'lag_sec': float(now - end), 'duration_ms': res['duration_ms'], 'model_name': '', 'model_version': '', 'error': err}])
        except ChError:
            log.exception('could not write run log')
        if not ok:
            raise ChError(err)
        return res

    def maybe_campaign(self, asof):
        """Threat/traffic correlation on a slower cadence than the 5-minute scorer. Its failure is reported but never blocks scoring or moves the checkpoint."""
        last = self.get_state('campaign', 'last_run')
        if last and time.time() - int(last) < self.cfg.campaign_interval_sec:
            return
        try:
            fs, _, dets = self.campaign(asof)
            self.set_state('campaign', 'last_run', int(time.time()))
            self.metrics['campaign_error'] = ''
            self.metrics['campaign_detections'] = len(dets)
        except Exception as e:
            self.metrics['campaign_error'] = str(e)[:300]
            log.exception('campaign correlation failed')

    def process_backtests(self, budget_sec=600):
        """At most one pending backtest request per call (requests arrive as 'backtest' rows in ndr_ml_commands). The result goes to ndr_ml_state, component 'backtest'."""
        from . import backtest as BT
        try:
            reqs = self.writer.query(f"SELECT toString(command_id) AS id, params FROM `{self.cfg.database}`.ndr_ml_commands WHERE command = 'backtest' AND created_at >= now() - INTERVAL 1 DAY ORDER BY created_at LIMIT 20")
        except ChError:
            return None
        for r in reqs:
            if self.get_state('backtest', r['id']) is not None:
                continue
            try:
                req = json.loads(r['params'] or '{}')
                res = BT.run(self, req, budget_sec)
            except Exception as e:                          # a bad request becomes a visible failed result, never a crash of the scoring loop
                res = {'status': 'failed', 'reason': str(e)[:300]}
                log.exception('backtest failed')
            self.set_state('backtest', r['id'], json.dumps(res, default=str))
            return r['id']
        return None

    # ------------------------------------------------------- batch jobs
    def backfill(self, t0, t1, chunk_sec=3600, progress=print):
        """Features and relationships for history, chunk by chunk (no detections are written). Then sets the scoring watermark to t1.
        The start is clamped to the first event actually stored, so history_from is a fact, not the requested lookback."""
        first = self.reader.query(f'SELECT toUInt32(min(event_time)) AS t FROM `{self.cfg.database}`.`{self.cfg.traffic_table}` WHERE event_time >= {{t0:DateTime(\'UTC\')}}', {'t0': fmt(t0)})
        if not first or not first[0].get('t'):
            raise ChError('traffic_logs has no events in the requested history; nothing to backfill')
        t0 = max(t0, int(first[0]['t']))
        t = t0 - t0 % self.cfg.window_sec
        while t < t1:
            e = min(t + chunk_sec, t1)
            feats, n = self.extract(t, e)
            self.writer.insert('ndr_ml_features', feats)
            progress(f'{fmt(t)} -> {fmt(e)}: {len(feats)} feature rows, {n} relationships')
            t = e
        self.set_state('score', 'watermark', t1 - t1 % self.cfg.window_sec)
        self.set_state('score', 'history_from', t0)

    def history_days(self, t1):
        hf = self.get_state('score', 'history_from')
        return (t1 - int(hf)) / 86400 if hf else 0.0

    def build_baselines(self, t0, t1):
        days = self.history_days(t1)
        if days < self.cfg.min_baseline_days:
            raise InsufficientHistory(f'{days:.2f} days of history (from the backfill), need at least {self.cfg.min_baseline_days:g} (NDR_ML_MIN_BASELINE_DAYS); per-asset baselines would be meaningless')
        p = {'t0': fmt(t0), 't1': fmt(t1), 'min_n': self.cfg.min_baseline_samples, 'schema': F.SCHEMA_VERSION}
        weekly = (t1 - t0) / 86400 >= B.WEEKLY_MIN_DAYS        # hour-of-week buckets only with two or more weeks of clean history
        for population in (False, True):
            self.writer.execute(B.insert_sql(self.cfg.database, self.cfg.window_sec, population, weekly), p)
        n = int(self.writer.query(f'SELECT count() AS n FROM `{self.cfg.database}`.ndr_ml_baselines FINAL WHERE baseline_to = {{t1:DateTime(\'UTC\')}}', {'t1': fmt(t1)})[0]['n'])
        self.set_state('baseline', 'built_at', int(time.time()))
        self.set_state('baseline', 'span', json.dumps([t0, t1]))
        return n

    def _training_rows(self, pop, t0, t1):
        gate = M.POPULATIONS[pop][0]
        q = (f'SELECT toUInt32(window_start) AS window_start, features FROM `{self.cfg.database}`.ndr_ml_features FINAL '
             f"WHERE entity_type = {{et:String}} AND window_sec = {{w:UInt32}} AND window_start >= {{t0:DateTime('UTC')}} AND window_start < {{t1:DateTime('UTC')}} "
             f'AND mapContains(features, {{g:String}}) AND {B.flagged_sql(self.cfg.database, self.cfg.window_sec)} ORDER BY cityHash64(entity, window_start) LIMIT {{lim:UInt32}}')
        return self.writer.query(q, {'et': M.ENTITY_TYPE[pop], 'w': self.cfg.window_sec, 't0': fmt(t0), 't1': fmt(t1), 'g': gate, 'lim': int(self.cfg.if_max_train_samples * 1.25)},
                                 settings={'max_result_rows': str(int(self.cfg.if_max_train_samples * 1.25) + 10)})

    def _train_cluster(self, pop, tr, ho, t0, split, promote, result):
        """Clustering candidate next to the forest; its failure never affects the forest result, and it is promoted only after its own gate."""
        name = CL.name(pop)
        try:
            cand = CL.train(pop, tr, self.cfg, fmt(t0), fmt(split))
            active = self.store.load_active(name)
            ok, metrics, reasons = CL.evaluate(cand, ho, self.cfg, active[0] if active else None)
            version = self.store.save_candidate(cand, t0, split, metrics, 'trained')
            if ok and promote:
                self.store.promote(name, version)
            elif not ok:
                self.store.reject(name, version, reasons)
            result['cluster'] = {'version': version, 'promoted': bool(ok and promote), 'metrics': metrics, 'reasons': reasons}
        except M.InsufficientData as e:
            result['cluster'] = {'skipped': str(e)}
        except Exception as e:
            result['cluster'] = {'error': str(e)[:300]}
            log.exception('clustering training failed for %s; the previous clustering model stays active', pop)

    def train(self, t0, t1, populations=None, promote=True):
        """Train a candidate per population on the earlier 80% of the span, evaluate on the latest 20%, promote only if it passes."""
        out = {}
        split = t0 + int((t1 - t0) * 0.8)
        for pop in populations or M.POPULATIONS:
            started = time.time()
            try:
                rows = self._training_rows(pop, t0, t1)
                tr = [r for r in rows if r['window_start'] < split]
                ho = [r for r in rows if r['window_start'] >= split]
                cand = M.train(pop, tr, self.cfg, fmt(t0), fmt(split))
                active = self.store.load_active(pop)
                ok, metrics, reasons = M.evaluate(cand, ho, self.cfg, active[0] if active else None)
                version = self.store.save_candidate(cand, t0, split, metrics, 'trained')
                if ok and promote:
                    self.store.promote(pop, version)
                elif not ok:
                    self.store.reject(pop, version, reasons)
                out[pop] = {'version': version, 'promoted': bool(ok and promote), 'metrics': metrics, 'reasons': reasons}
                status = 1
                self._train_cluster(pop, tr, ho, t0, split, promote, out[pop])
            except M.InsufficientData as e:
                out[pop] = {'skipped': str(e)}; status = 0
            except Exception as e:
                out[pop] = {'error': str(e)[:300]}; status = 0
                log.exception('training failed for %s; the previous model stays active', pop)
            self.writer.insert('ndr_ml_runs', [{'started_at': datetime.fromtimestamp(started, timezone.utc).strftime(DT + '.000'), 'finished_at': datetime.now(timezone.utc).strftime(DT + '.000'),
                                                'kind': 'train', 'ok': status, 'window_from': t0, 'window_to': t1, 'rows_read': 0, 'entities': 0, 'detections': 0, 'lag_sec': 0.0,
                                                'duration_ms': int((time.time() - started) * 1000), 'model_name': pop, 'model_version': out[pop].get('version', ''), 'error': json.dumps(out[pop])[:500] if not status else ''}])
        if any(v.get('promoted') for v in out.values()):
            self.set_state('train', 'last_success', int(time.time()))
        return out


class NotBootstrapped(RuntimeError):
    pass


class InsufficientHistory(RuntimeError):
    pass
