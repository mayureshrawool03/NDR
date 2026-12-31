"""Traffic-direction classification.

Facts established from the live data (see docs/ML_INSPECTION.md): the firewall records src_zone / dst_zone (LAN, WAN, VPN, DMZ). WAN is the outside.
Inbound sessions are logged with the PUBLIC address as dst_ip and the real internal server in nat_dst_ip (DNAT), and outbound sessions carry the
public translated address in nat_src_ip (SNAT). So the *asset* of an inbound session is nat_dst_ip when it is set, not dst_ip. The original
addresses are never overwritten: both pre- and post-NAT values stay on the flow.

Rules (first match wins), each with a recorded basis so the UI can show why:
  zones known, src external, dst internal  -> INBOUND      (basis zone)
  zones known, src internal, dst external  -> OUTBOUND     (basis zone)
  zones known, both internal               -> EAST_WEST    (basis zone)
  zones known, both external               -> UNKNOWN      (transit / hairpin: neither end is ours)
  a zone missing, both IPs resolvable      -> by IP ranges (basis ip_range, lower confidence)
  anything else                            -> UNKNOWN
VPN is internal unless listed in NDR_EXTERNAL_ZONES. Proxies and load balancers are not detectable from this telemetry and are not guessed.
The same logic exists as SQL (direction_sql) for aggregation and as Python (classify) for tests and single events; tests keep them in step."""
from __future__ import annotations
import ipaddress
from dataclasses import dataclass

INBOUND, OUTBOUND, EAST_WEST, UNKNOWN = 'inbound', 'outbound', 'east_west', 'unknown'
NO_NAT = ('', '0.0.0.0', '::')


def _q(s: str) -> str:
    if not all(c.isalnum() or c in '_.- ' for c in s):
        raise ValueError(f'unsafe zone name {s!r}')
    return "'" + s + "'"


@dataclass(frozen=True)
class DirectionPolicy:
    external_zones: tuple = ('WAN',)
    internal_zones: tuple = ()
    internal_cidrs: tuple = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7')

    def _nets(self):
        return [ipaddress.ip_network(c) for c in self.internal_cidrs]

    # ---------------------------------------------------------------- python
    def _zone_side(self, zone: str):
        if not zone:
            return None
        if zone in self.external_zones:
            return 'ext'
        if self.internal_zones and zone not in self.internal_zones:
            return None            # a zone we were not told about: do not guess
        return 'int'

    def _ip_side(self, ip: str):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if a.is_unspecified or a.is_multicast:
            return None
        return 'int' if any(a in n for n in self._nets()) else 'ext'

    def classify(self, src_zone, dst_zone, src_ip, dst_ip):
        s, d = self._zone_side(src_zone), self._zone_side(dst_zone)
        basis = 'zone'
        if s is None or d is None:
            s, d, basis = self._ip_side(src_ip), self._ip_side(dst_ip), 'ip_range'
        if s is None or d is None:
            return UNKNOWN, 'none'
        if s == 'ext' and d == 'int':
            return INBOUND, basis
        if s == 'int' and d == 'ext':
            return OUTBOUND, basis
        if s == 'int' and d == 'int':
            return EAST_WEST, basis
        return UNKNOWN, basis

    # ------------------------------------------------------------------- sql
    def _sql_zone(self, col):
        ext = ','.join(_q(z) for z in self.external_zones)
        if self.internal_zones:
            inn = ','.join(_q(z) for z in self.internal_zones)
            return f"multiIf({col} IN ({ext}), 'ext', {col} IN ({inn}), 'int', '')"
        return f"multiIf({col} = '', '', {col} IN ({ext}), 'ext', 'int')"

    def _sql_ip(self, col):
        v4 = [c for c in self.internal_cidrs if ':' not in c]
        v6 = [c for c in self.internal_cidrs if ':' in c]
        conds = [f"isIPAddressInRange({col}, '{c}')" for c in v4 + v6]
        inside = ' OR '.join(conds) or '0'
        return f"multiIf(toIPv4OrNull({col}) IS NULL AND toIPv6OrNull({col}) IS NULL, '', {col} IN ('0.0.0.0','::'), '', {inside}, 'int', 'ext')"

    def direction_sql(self) -> str:
        """SQL expression yielding 'inbound' | 'outbound' | 'east_west' | 'unknown' for a traffic_logs row."""
        s_z, d_z = self._sql_zone('src_zone'), self._sql_zone('dst_zone')
        s_i, d_i = self._sql_ip('src_ip'), self._sql_ip('dst_ip')
        s = f"if({s_z} != '' AND {d_z} != '', {s_z}, {s_i})"
        d = f"if({s_z} != '' AND {d_z} != '', {d_z}, {d_i})"
        return (f"multiIf(({s}) = '' OR ({d}) = '', 'unknown', ({s}) = 'ext' AND ({d}) = 'int', 'inbound', "
                f"({s}) = 'int' AND ({d}) = 'ext', 'outbound', ({s}) = 'int' AND ({d}) = 'int', 'east_west', 'unknown')")

    def basis_sql(self) -> str:
        s_z, d_z = self._sql_zone('src_zone'), self._sql_zone('dst_zone')
        return f"if({s_z} != '' AND {d_z} != '', 'zone', 'ip_range')"


def inbound_asset(dst_ip: str, nat_dst_ip: str) -> str:
    """The internal asset an inbound session reached: the DNAT target when present, else the destination address."""
    return dst_ip if nat_dst_ip in NO_NAT else nat_dst_ip
