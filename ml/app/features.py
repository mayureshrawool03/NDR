"""Incremental feature extraction from traffic_logs.

One pass over the half-open range [t0, t1) (event_time, which for this firewall is the session end) produces, per window, per perspective:

  view  asset   meaning
  out   src_ip  an internal asset's OUTBOUND sessions            (peer = external destination)
  in    server  an internal asset's INBOUND sessions              (peer = external source; server = nat_dst_ip when DNATed)
  ewc   src_ip  an internal asset as the CLIENT of east-west       (peer = internal server)
  ews   server  an internal asset as the SERVER of east-west       (peer = internal client)
  src   src_ip  an EXTERNAL source's inbound sessions               (peer = the internal asset it reached) -> scanning / flooding

Byte direction: bytes_sent is client->server, bytes_received is server->client (PAN-OS). `up` is therefore data the SOURCE sent. For an outbound
session `out_up` is what the asset uploaded: the exfiltration-relevant number.

Features are only produced when their source columns exist (checked by schema.py); nothing is imputed. Counts of distinct values are exact
within a window. Cardinality is bounded: external-source windows are kept only when they show volume, port diversity or denies.
"""
from __future__ import annotations
from dataclasses import dataclass
from .direction import DirectionPolicy

SCHEMA_VERSION = 1
ASSET_VIEWS = ('out', 'in', 'ewc', 'ews')
METRICS = ('sessions', 'up', 'down', 'packets', 'peers', 'dports', 'apps', 'denied', 'rst_srv', 'max_elapsed', 'avg_elapsed', 'tcp', 'udp')
# columns the extraction needs; schema.py verifies them before the first run
REQUIRED_COLUMNS = ('event_time', 'src_ip', 'dst_ip', 'nat_dst_ip', 'src_zone', 'dst_zone', 'dst_port', 'protocol', 'application', 'action',
                    'session_end_reason', 'bytes_sent', 'bytes_received', 'packets', 'elapsed_sec')

NO_NAT_SQL = "('', '0.0.0.0', '::')"
SERVER_ASSET_SQL = f"if(nat_dst_ip IN {NO_NAT_SQL}, dst_ip, nat_dst_ip)"


@dataclass(frozen=True)
class Extractor:
    db: str
    table: str
    policy: DirectionPolicy
    window_sec: int
    src_min_sessions: int = 20      # external-source windows below all three bars are not stored (cardinality guard)
    src_min_dports: int = 5
    src_min_denied: int = 5

    def window_sql(self) -> str:
        w = int(self.window_sec)
        return f"""
SELECT window_start, view, asset,
  count() AS sessions, sum(bytes_sent) AS up, sum(bytes_received) AS down, sum(packets) AS packets,
  uniqExact(peer) AS peers, uniqExact(dst_port) AS dports, uniqExact(application) AS apps,
  countIf(action != 'allow') AS denied, countIf(session_end_reason = 'tcp-rst-from-server') AS rst_srv,
  maxIf(elapsed_sec, elapsed_sec > 0) AS max_elapsed, avgIf(elapsed_sec, elapsed_sec > 0) AS avg_elapsed,
  countIf(protocol = 'tcp') AS tcp, countIf(protocol = 'udp') AS udp
FROM (
  SELECT toStartOfInterval(event_time, INTERVAL {w} SECOND) AS window_start,
         {self.policy.direction_sql()} AS direction,
         if(nat_dst_ip IN {NO_NAT_SQL}, dst_ip, nat_dst_ip) AS server,
         bytes_sent, bytes_received, packets, dst_port, application, action, session_end_reason, elapsed_sec, protocol,
         arrayJoin(arrayFilter(v -> v.1, [
           (direction = 'outbound',  'out', src_ip, dst_ip),
           (direction = 'inbound',   'in',  server, src_ip),
           (direction = 'inbound',   'src', src_ip, server),
           (direction = 'east_west', 'ewc', src_ip, dst_ip),
           (direction = 'east_west', 'ews', server, src_ip)])) AS v,
         v.2 AS view, v.3 AS asset, v.4 AS peer
  FROM `{self.db}`.`{self.table}`
  WHERE event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}}
)
GROUP BY window_start, view, asset
HAVING view != 'src' OR sessions >= {int(self.src_min_sessions)} OR dports >= {int(self.src_min_dports)} OR denied >= {int(self.src_min_denied)}
ORDER BY window_start, view, asset
""".strip()

    def global_sql(self) -> str:
        w = int(self.window_sec)
        return f"""
SELECT toStartOfInterval(event_time, INTERVAL {w} SECOND) AS window_start, {self.policy.direction_sql()} AS direction,
  count() AS sessions, sum(bytes_sent) AS up, sum(bytes_received) AS down, sum(packets) AS packets,
  uniqExact(src_ip) AS src_ips, uniqExact(dst_ip) AS dst_ips, uniqExact(dst_port) AS dports, uniqExact(application) AS apps,
  countIf(action != 'allow') AS denied
FROM `{self.db}`.`{self.table}`
WHERE event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}}
GROUP BY window_start, direction ORDER BY window_start, direction
""".strip()

    def pairs_sql(self) -> str:
        """Distinct relationships in the range, for the first-seen table. Only perspectives where the peer is meaningful."""
        return f"""
SELECT direction, asset, peer, toUInt32(min(event_time)) AS first_seen, toUInt32(max(event_time)) AS last_seen,
       count() AS sessions, sum(bytes_sent) AS bytes_up, sum(bytes_received) AS bytes_down
FROM (
  SELECT event_time, bytes_sent, bytes_received, {self.policy.direction_sql()} AS d,
         if(nat_dst_ip IN {NO_NAT_SQL}, dst_ip, nat_dst_ip) AS server,
         arrayJoin(arrayFilter(v -> v.1, [
           (d = 'outbound', 'out', src_ip, dst_ip), (d = 'inbound', 'in', server, src_ip),
           (d = 'east_west', 'ewc', src_ip, dst_ip)])) AS v,
         v.2 AS direction, v.3 AS asset, v.4 AS peer
  FROM `{self.db}`.`{self.table}`
  WHERE event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}}
)
GROUP BY direction, asset, peer
""".strip()


def new_peers_sql(db: str, window_sec: int) -> str:
    """Relationships whose first sighting falls in [t0, t1), counted per asset and window. Needs the relationships table already updated."""
    return f"""
SELECT direction, asset, toStartOfInterval(fs, INTERVAL {int(window_sec)} SECOND) AS window_start, count() AS new_peers
FROM (SELECT direction, asset, peer, min(first_seen) AS fs FROM `{db}`.ndr_ml_relationships GROUP BY direction, asset, peer
      HAVING fs >= {{t0:DateTime('UTC')}} AND fs < {{t1:DateTime('UTC')}})
GROUP BY direction, asset, window_start
""".strip()


def pivot(rows, window_sec: int):
    """Window rows -> feature rows ready for ndr_ml_features. Asset views are merged into one map per (window, asset);
    each key is `{view}_{metric}`. Non-finite values are dropped, never replaced."""
    out = {}
    for r in rows:
        et = 'src' if r['view'] == 'src' else 'asset'
        key = (r['window_start'], et, r['asset'])
        feats = out.setdefault(key, {})
        for m in METRICS:
            v = r.get(m)
            if v is None:
                continue
            v = float(v)
            if v != v or v in (float('inf'), float('-inf')):
                continue
            feats[f"{r['view']}_{m}"] = v
    return [{'window_start': k[0], 'window_sec': window_sec, 'entity_type': k[1], 'entity': k[2], 'schema_version': SCHEMA_VERSION, 'features': f}
            for k, f in out.items()]


def global_rows(rows, window_sec: int):
    out = []
    for r in rows:
        f = {f"{k}": float(v) for k, v in r.items() if k not in ('window_start', 'direction') and v is not None}
        out.append({'window_start': r['window_start'], 'window_sec': window_sec, 'entity_type': 'global', 'entity': r['direction'],
                    'schema_version': SCHEMA_VERSION, 'features': f})
    return out


def attach_new_peers(feature_rows, new_rows):
    """Adds `{view}_new_peers` from the relationships table. Relationship directions are out / in / ewc."""
    idx = {(r['window_start'], r['entity_type'], r['entity']): r for r in feature_rows}
    for n in new_rows:
        r = idx.get((n['window_start'], 'asset', n['asset']))
        if r is not None:
            r['features'][f"{n['direction']}_new_peers"] = float(n['new_peers'])
