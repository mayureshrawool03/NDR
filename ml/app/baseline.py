"""Hierarchical baselines built from stored features (never from live traffic, and not from windows that were themselves flagged).

Levels, most specific first: the entity's own hour-of-day bucket -> the entity's all-hours bucket -> the population ('*') for the same hour -> the
population all-hours. A level is used only when it has at least `min_samples` windows; the level used is recorded with every score, so an analyst can
tell a strong per-asset baseline from a fallback. There is one row per (entity, metric, bucket), not one model per IP.

Maturity: with N days of history, hour-of-day buckets have roughly N * (3600 / window) samples and day-of-week buckets are not built at all
(a week of history is needed for that). Baseline rows record the span they were built from."""
from __future__ import annotations
from dataclasses import dataclass

ALL_HOURS = 255
POPULATION = '*'
TZ_OFFSET = 19800               # Asia/Kolkata, the zone the SQL below buckets in
WEEK_BASE = 24                  # buckets 24..191 = 24 + weekday(Mon=0) * 24 + hour: hour-of-week seasonality
WEEKLY_MIN_DAYS = 14            # a weekly bucket needs at least two occurrences of that hour-of-week


def time_buckets(window_start):
    """(hour, week_bucket) of a window start in the baseline zone. Single source of truth for every lookup: the UTC hour must never be used."""
    t = int(window_start) + TZ_OFFSET
    hour = (t % 86400) // 3600
    dow = ((t // 86400) + 3) % 7                       # 1970-01-01 was a Thursday; Monday = 0
    return hour, WEEK_BASE + dow * 24 + hour


def flagged_sql(db: str, window_sec: int) -> str:
    """Condition excluding (entity, window) pairs that already carry a high/critical detection or a confirmed attack, so an attack is not
    learned as normal. Columns entity_type, entity, window_start must be in scope; {t0:DateTime('UTC')} bounds the detections read."""
    return f"""(entity_type, entity, window_start) NOT IN (
      SELECT d.entity_type, d.entity, toStartOfInterval(d.first_seen, INTERVAL {int(window_sec)} SECOND) + i * {int(window_sec)}
      FROM (SELECT * FROM `{db}`.ndr_ml_detections FINAL WHERE day >= toDate({{t0:DateTime('UTC')}}) - 1
              AND (severity IN ('high', 'critical') OR detection_id IN (SELECT detection_id FROM `{db}`.ndr_ml_feedback WHERE action = 'confirmed_attack'))) AS d
      ARRAY JOIN range(least(288, intDiv(toUInt32(d.last_seen) - toUInt32(toStartOfInterval(d.first_seen, INTERVAL {int(window_sec)} SECOND)), {int(window_sec)}) + 1)) AS i)"""


def build_sql(db: str, window_sec: int, population: bool, weekly: bool = False) -> str:
    ent = "'*'" if population else 'entity'
    q = 'quantileTDigest(0.5)' if population else 'quantileExact(0.5)'
    qp = 'quantileTDigest(0.95)' if population else 'quantileExact(0.95)'
    flagged = flagged_sql(db, window_sec)
    hr = "toUInt8(toHour(window_start, 'Asia/Kolkata'))"
    buckets = f"[{hr}, 255, toUInt8({WEEK_BASE} + toDayOfWeek(window_start, 1, 'Asia/Kolkata') * 24 + {hr})]" if weekly and not population else f'[{hr}, 255]'
    return f"""
WITH base AS (
  SELECT entity_type, {ent} AS ent, k AS metric, arrayJoin({buckets}) AS bucket, v
  FROM `{db}`.ndr_ml_features FINAL ARRAY JOIN mapKeys(features) AS k, mapValues(features) AS v
  WHERE window_sec = {int(window_sec)} AND window_start >= {{t0:DateTime('UTC')}} AND window_start < {{t1:DateTime('UTC')}} AND entity_type != 'global'
    AND {flagged}
), med AS (
  SELECT entity_type, ent, metric, bucket, {q}(v) AS m, {qp}(v) AS p95, max(v) AS mx, count() AS n FROM base GROUP BY entity_type, ent, metric, bucket HAVING n >= {{min_n:UInt32}}
)
SELECT entity_type, ent AS entity, metric, toUInt32({int(window_sec)}) AS window_sec, bucket, any(m) AS median, {q}(abs(v - m)) AS mad, any(p95) AS p95, any(mx) AS max_value, toUInt32(any(n)) AS n_samples,
       {{t0:DateTime('UTC')}} AS baseline_from, {{t1:DateTime('UTC')}} AS baseline_to, toUInt16({{schema:UInt16}}) AS schema_version
FROM base INNER JOIN med USING (entity_type, ent, metric, bucket)
GROUP BY entity_type, ent, metric, bucket
""".strip()


def insert_sql(db: str, window_sec: int, population: bool, weekly: bool = False) -> str:
    """The whole baseline build runs inside ClickHouse (INSERT ... SELECT): nothing is pulled into Python, so a large fleet cannot exhaust the worker's memory."""
    cols = 'entity_type, entity, metric, window_sec, bucket, median, mad, p95, max_value, n_samples, baseline_from, baseline_to, schema_version'
    return f"INSERT INTO `{db}`.ndr_ml_baselines ({cols})\n" + build_sql(db, window_sec, population, weekly)


@dataclass
class Baseline:
    median: float
    mad: float
    p95: float
    n: int
    level: str          # entity_hour | entity_all | population_hour | population_all
    bucket: int
    span_from: int = 0
    span_to: int = 0


def _ts(v) -> int:
    """ClickHouse returns DateTime as 'YYYY-MM-DD HH:MM:SS' (UTC) in JSON; accept that or an epoch."""
    if not v:
        return 0
    if isinstance(v, (int, float)):
        return int(v)
    from datetime import datetime, timezone
    return int(datetime.strptime(str(v), '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc).timestamp())


class BaselineSet:
    """In-memory lookup over baseline rows."""

    def __init__(self, rows=()):
        self._d = {}
        for r in rows:
            self._d[(r['entity_type'], r['entity'], r['metric'], int(r['bucket']))] = r

    def __len__(self):
        return len(self._d)

    def lookup(self, entity_type, entity, metric, hour, min_samples, week_bucket=None):
        levels = (('entity_week', entity, week_bucket),) if week_bucket is not None else ()
        for level, ent, b in levels + (('entity_hour', entity, hour), ('entity_all', entity, ALL_HOURS),
                              ('population_hour', POPULATION, hour), ('population_all', POPULATION, ALL_HOURS)):
            r = self._d.get((entity_type, ent, metric, b))
            if r is not None and int(r['n_samples']) >= min_samples:
                return Baseline(float(r['median']), float(r['mad']), float(r['p95']), int(r['n_samples']), level, b,
                                _ts(r.get('baseline_from')), _ts(r.get('baseline_to')))
        return None
