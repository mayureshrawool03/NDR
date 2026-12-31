"""Application-layer detections: web (HTTP request logs), DNS, and authentication outcomes.

These sources are NOT part of the current telemetry (only Palo Alto traffic and threat logs are ingested). Each detector is therefore GATED: it runs only when its table
is configured (NDR_ML_HTTP_TABLE / NDR_ML_DNS_TABLE / NDR_ML_AUTH_TABLE), exists, and has every column of the contract below. Otherwise the source is reported as
`not_configured` / `table_missing` / `missing_columns` and NOTHING is detected or implied. The contracts are in docs/APP_TELEMETRY.md.

What each detector can honestly say:
  * Web: request CONTENT matches an attack-shaped pattern (sensitive path, traversal, SQL-injection-like, script-like string). The log does not show whether the application was
    vulnerable; the evidence states how many of the matching requests got a 2xx/3xx answer, which is a lead, not proof of exploitation. Rates and 4xx/5xx ratios are static
    thresholds (no per-site baseline), so they are weak evidence.
  * DNS: query-rate, NXDOMAIN-burst and tunnelling INDICATORS (many unique subdomains of one registered domain together with long or high-entropy labels or TXT/NULL types).
    Rare CDN/telemetry domains look similar, so a lone unique-subdomain count never fires.
  * Auth: failures are counted ONLY from an explicit `outcome = 'failure'` field. A burst of firewall connections is never read as failed logins (see sensitive.py).
    "Success after failures" reports an observed sequence, not a confirmed compromise.
Everything read from these logs is untrusted text: strings placed in evidence are reduced to a safe character set and truncated; they are never executed or interpreted."""
from __future__ import annotations
import logging, math, re
from collections import Counter

from .chclient import ChError
from .findings import Finding

log = logging.getLogger('ndr_ml.applayer')
VERSION = '2026.10.18'

CONTRACTS = {
    'http': {'required': ['event_time', 'src_ip', 'dst_host', 'method', 'uri', 'status']},
    'dns': {'required': ['event_time', 'src_ip', 'query_name', 'query_type', 'rcode']},
    'auth': {'required': ['event_time', 'src_ip', 'username', 'service', 'outcome', 'dst_host']},
}
TABLE_ATTR = {'http': 'http_table', 'dns': 'dns_table', 'auth': 'auth_table'}

RE_SENSITIVE = r'(^|/)(\.env|\.git(/|$)|\.svn|\.ds_store|wp-admin|wp-login\.php|xmlrpc\.php|phpmyadmin|pma/|adminer|actuator(/|$)|server-status|etc/passwd|web-inf|config\.php|\.aws/|id_rsa|backup\.(zip|sql|tar))'
RE_TRAVERSAL = r'\.\.(/|\\)'
RE_SQLI = r"(\bunion(\s|/\*.*?\*/)+(all\s+)?select\b|'\s*or\s*'?1'?\s*=\s*'?1|\bor\s+1\s*=\s*1|sleep\s*\(|benchmark\s*\(|information_schema|waitfor\s+delay|;\s*drop\s+table|extractvalue\s*\(|updatexml\s*\()"
RE_XSS = r'(<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*onload|document\.cookie|alert\s*\()'
RE_AUTH_PATH = r'/(login|signin|sign-in|auth|oauth/token|token|session|wp-login\.php|admin/login|api/login)(/|\?|$)'
ERR_RATIO = 0.5                      # 4xx+5xx share that makes an error burst notable
NX_RATIO = 0.5
DECODED = 'lower(decodeURLFormComponent(decodeURLFormComponent(uri)))'
SAFE = re.compile(r'[^A-Za-z0-9._:/@=?&%#~,;+*-]')


def clean(s, n=120):
    """Untrusted log text -> a short, printable-ASCII string safe to display (no markup, no control characters)."""
    return SAFE.sub('_', str(s))[:n]


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


# ------------------------------------------------------------------ availability
def availability(reader, cfg):
    """-> {source: {'status': ..., 'table': ..., 'missing': [...]}}. status: not_configured | table_missing | missing_columns | enabled."""
    out = {}
    for src, contract in CONTRACTS.items():
        table = getattr(cfg, TABLE_ATTR[src])
        if not table:
            out[src] = {'status': 'not_configured', 'table': '', 'missing': []}; continue
        cols = {r['name'] for r in reader.query('SELECT name FROM system.columns WHERE database = {d:String} AND table = {t:String}', {'d': cfg.database, 't': table})}
        if not cols:
            out[src] = {'status': 'table_missing', 'table': table, 'missing': []}; continue
        miss = [c for c in contract['required'] if c not in cols]
        out[src] = {'status': 'missing_columns' if miss else 'enabled', 'table': table, 'missing': miss}
    return out


# ------------------------------------------------------------------ web
def _http_sql(db, table, ws):
    return f"""
SELECT src_ip, dst_host AS target, w, count() AS requests, min(t) AS first_ts, max(t) AS last_ts,
  countIf(match(u, {{re_sens:String}})) AS sensitive, countIf(match(u, {{re_sens:String}}) AND status < 400) AS sensitive_ok,
  countIf(match(u, {{re_trav:String}})) AS traversal, countIf(match(u, {{re_trav:String}}) AND status < 400) AS traversal_ok,
  countIf(match(u, {{re_sqli:String}})) AS sqli, countIf(match(u, {{re_sqli:String}}) AND status < 400) AS sqli_ok,
  countIf(match(u, {{re_xss:String}})) AS xss, countIf(match(u, {{re_xss:String}}) AND status < 400) AS xss_ok,
  countIf(status >= 400 AND status < 500) AS c4xx, countIf(status >= 500) AS c5xx,
  countIf(status IN (401, 403) AND match(u, {{re_auth:String}})) AS authfail,
  groupArrayIf(3)(substring(uri, 1, 160), match(u, {{re_sqli:String}})) AS ex_sqli, groupArrayIf(3)(substring(uri, 1, 160), match(u, {{re_trav:String}})) AS ex_trav,
  groupArrayIf(3)(substring(uri, 1, 160), match(u, {{re_xss:String}})) AS ex_xss, groupArrayIf(3)(substring(uri, 1, 160), match(u, {{re_sens:String}})) AS ex_sens
FROM (SELECT src_ip, dst_host, status, uri, toUInt32(event_time) AS t, toUInt32(toStartOfInterval(event_time, INTERVAL {int(ws)} SECOND)) AS w, {DECODED} AS u
      FROM `{db}`.`{table}` WHERE event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}})
GROUP BY src_ip, target, w
HAVING sensitive >= {{m_sens:UInt32}} OR traversal >= {{m_trav:UInt32}} OR sqli >= {{m_sqli:UInt32}} OR xss >= {{m_xss:UInt32}} OR authfail >= {{m_auth:UInt32}}
   OR requests >= {{m_rate:UInt32}} OR (requests >= {{m_err:UInt32}} AND (c4xx + c5xx) >= {ERR_RATIO} * requests)
ORDER BY requests DESC LIMIT {{limit:UInt32}}"""


def web(reader, cfg, t0, t1, fmt):
    R, db, table, ws = cfg.rules, cfg.database, cfg.http_table, cfg.window_sec
    p = {'t0': fmt(t0), 't1': fmt(t1), 're_sens': RE_SENSITIVE, 're_trav': RE_TRAVERSAL, 're_sqli': RE_SQLI, 're_xss': RE_XSS, 're_auth': RE_AUTH_PATH,
         'm_sens': R['web_sensitive_paths']['min_requests'], 'm_trav': R['web_traversal']['min_requests'], 'm_sqli': R['web_sqli']['min_requests'], 'm_xss': R['web_xss']['min_requests'],
         'm_auth': R['web_auth_abuse']['min_failures'], 'm_rate': R['web_request_rate']['min_requests'], 'm_err': R['web_error_rate']['min_requests'], 'limit': 500}
    out = []
    for r in reader.query(_http_sql(db, table, ws), p):
        n, src, tgt, w = int(r['requests']), r['src_ip'], r['target'], int(r['w'])

        def add(rule, cat, count, thr, text, observed, ex=None, strength_scale=8):
            out.append(Finding('rule', cat, 'inbound', 'src', src, w, ws, src_ip=src, dst_ip=clean(tgt, 80), asset=clean(tgt, 80), rule_id=rule, rule_version=VERSION,
                               rule_strength=max(0.0, min(1.0, count / (strength_scale * thr))) * 0.8, baseline_checked=False, first_ts=int(r['first_ts']), last_ts=int(r['last_ts']), obs_count=int(count),
                               observed={**observed, 'requests_in_window': n, 'examples': [clean(x) for x in (ex or [])]}, evidence=[text]))
        for rule, cat, key, label in (('web_sensitive_paths', 'web_sensitive_path_probing', 'sensitive', 'requests for sensitive or administrative paths (for example /.env, /.git, phpMyAdmin, actuator)'),
                                      ('web_traversal', 'web_path_traversal_indicators', 'traversal', 'requests containing directory-traversal sequences'),
                                      ('web_sqli', 'web_sql_injection_indicators', 'sqli', 'requests containing SQL-injection-like strings'),
                                      ('web_xss', 'web_xss_indicators', 'xss', 'requests containing script-injection-like strings')):
            c, ok = int(r[key]), int(r[key + '_ok'])
            if c >= R[rule]['min_requests']:
                ex = r.get('ex_' + {'sensitive': 'sens', 'traversal': 'trav'}.get(key, key)) or []
                add(rule, cat, c, R[rule]['min_requests'], f"{c} {label} from this source to {clean(tgt, 80)} within {ws // 60} minutes; {ok} of them received a 2xx/3xx response. "
                    f"The pattern is in the request text only: the log does not show whether the application is vulnerable or the attack worked (rule threshold {R[rule]['min_requests']})",
                    {key: c, f'{key}_with_2xx_3xx': ok, 'target': clean(tgt, 80)}, ex)
        a = int(r['authfail'])
        if a >= R['web_auth_abuse']['min_failures']:
            add('web_auth_abuse', 'web_auth_endpoint_abuse', a, R['web_auth_abuse']['min_failures'], f"{a} HTTP 401/403 responses on login or token endpoints of {clean(tgt, 80)} for this source within {ws // 60} minutes "
                f"(rule threshold {R['web_auth_abuse']['min_failures']}). The status codes are the application's own answers; account names are not in this log", {'auth_endpoint_failures': a, 'target': clean(tgt, 80)})
        errs = int(r['c4xx']) + int(r['c5xx'])
        if n >= R['web_error_rate']['min_requests'] and errs >= ERR_RATIO * n:
            add('web_error_rate', 'web_error_rate_anomaly', n, R['web_error_rate']['min_requests'], f"{errs} of {n} requests ({errs / n:.0%}) from this source to {clean(tgt, 80)} returned 4xx/5xx within {ws // 60} minutes "
                f"({int(r['c4xx'])} client errors, {int(r['c5xx'])} server errors). A static ratio, not compared with the site's normal error rate", {'client_errors': int(r['c4xx']), 'server_errors': int(r['c5xx'])})
        if n >= R['web_request_rate']['min_requests']:
            add('web_request_rate', 'web_request_rate_anomaly', n, R['web_request_rate']['min_requests'], f"{n} HTTP requests from this source to {clean(tgt, 80)} within {ws // 60} minutes (rule threshold {R['web_request_rate']['min_requests']}). "
                "A static rate with no per-site baseline: busy proxies, crawlers and load tests look the same, and this cannot distinguish a flood from legitimate load", {'requests': n})
    return out


# ------------------------------------------------------------------ dns
def web_dns_sql_rate(db, table, ws):
    return f"""
SELECT src_ip, toUInt32(toStartOfInterval(event_time, INTERVAL {int(ws)} SECOND)) AS w, count() AS queries, countIf(rcode = 'NXDOMAIN') AS nx, uniqExact(query_name) AS names,
       toUInt32(min(event_time)) AS first_ts, toUInt32(max(event_time)) AS last_ts
FROM `{db}`.`{table}` WHERE event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}}
GROUP BY src_ip, w HAVING queries >= {{m_rate:UInt32}} OR (queries >= {{m_nx:UInt32}} AND nx >= {NX_RATIO} * queries)
ORDER BY queries DESC LIMIT {{limit:UInt32}}"""


def dns_tunnel_sql(db, table, ws):
    return f"""
SELECT src_ip, cutToFirstSignificantSubdomain(query_name) AS domain, toUInt32(toStartOfInterval(event_time, INTERVAL {int(ws)} SECOND)) AS w,
       uniqExact(query_name) AS names, avg(length(query_name)) AS avg_len, max(arrayMax(arrayMap(x -> length(x), splitByChar('.', query_name)))) AS max_label,
       countIf(query_type IN ('TXT', 'NULL')) / count() AS txt_share, count() AS queries, groupArray(6)(query_name) AS sample, toUInt32(min(event_time)) AS first_ts, toUInt32(max(event_time)) AS last_ts
FROM `{db}`.`{table}` WHERE event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}} AND domain != ''
GROUP BY src_ip, domain, w HAVING names >= {{m_names:UInt32}} ORDER BY names DESC LIMIT {{limit:UInt32}}"""


def dns(reader, cfg, t0, t1, fmt):
    R, db, table, ws = cfg.rules, cfg.database, cfg.dns_table, cfg.window_sec
    out = []
    p = {'t0': fmt(t0), 't1': fmt(t1), 'limit': 500}
    for r in reader.query(web_dns_sql_rate(db, table, ws), {**p, 'm_rate': R['dns_query_rate']['min_queries'], 'm_nx': R['dns_nxdomain']['min_queries']}):
        q, nx, src, w = int(r['queries']), int(r['nx']), r['src_ip'], int(r['w'])
        base = dict(src_ip=src, rule_version=VERSION, baseline_checked=False, first_ts=int(r['first_ts']), last_ts=int(r['last_ts']), obs_count=q)
        if q >= R['dns_query_rate']['min_queries']:
            out.append(Finding('rule', 'dns_high_query_rate', 'outbound', 'asset', src, w, ws, asset=src, rule_id='dns_query_rate', rule_strength=min(1.0, q / (8 * R['dns_query_rate']['min_queries'])) * 0.8,
                               observed={'queries': q, 'distinct_names': int(r['names'])}, evidence=[f"{q} DNS queries ({int(r['names'])} distinct names) from {src} within {ws // 60} minutes (rule threshold {R['dns_query_rate']['min_queries']}). "
                               "A static rate with no per-client baseline: resolvers, proxies and busy servers look the same"], **base))
        if q >= R['dns_nxdomain']['min_queries'] and nx >= NX_RATIO * q:
            out.append(Finding('rule', 'dns_nxdomain_burst', 'outbound', 'asset', src, w, ws, asset=src, rule_id='dns_nxdomain', rule_strength=min(1.0, q / (8 * R['dns_nxdomain']['min_queries'])) * 0.7,
                               observed={'queries': q, 'nxdomain': nx, 'distinct_names': int(r['names'])}, evidence=[f"{nx} of {q} DNS queries ({nx / q:.0%}) from {src} returned NXDOMAIN within {ws // 60} minutes. "
                               "Many failed lookups are consistent with algorithmically generated domains, but also with misconfiguration, stale software and typos"], **base))
    for r in reader.query(dns_tunnel_sql(db, table, ws), {**p, 'm_names': R['dns_tunneling']['min_unique_subdomains']}):
        names = [str(x) for x in (r.get('sample') or [])]
        dom = str(r['domain'])
        labels = [n[:-len(dom) - 1] if n.endswith('.' + dom) else n for n in names]
        ent = max((entropy(l.replace('.', '')) for l in labels), default=0.0)
        avg_len, txt, mx = float(r['avg_len']), float(r['txt_share']), int(r['max_label'])
        shape = [s for ok, s in ((ent >= 3.2 and avg_len >= 25, f'high-entropy long names (entropy {ent:.1f} bits/char, mean length {avg_len:.0f})'),
                                 (avg_len >= 45 or mx >= 52, f'very long names (mean {avg_len:.0f}, longest label {mx} characters)'), (txt >= 0.5, f'{txt:.0%} TXT/NULL queries')) if ok]
        if not shape:                                   # many unique subdomains alone is normal for CDNs and telemetry: it never fires on its own
            continue
        n = int(r['names'])
        out.append(Finding('rule', 'dns_tunneling_indicators', 'outbound', 'asset', r['src_ip'], int(r['w']), ws, src_ip=r['src_ip'], asset=r['src_ip'], rule_id='dns_tunneling', rule_version=VERSION,
                           rule_strength=min(1.0, n / (8 * R['dns_tunneling']['min_unique_subdomains'])) * 0.8, baseline_checked=False, first_ts=int(r['first_ts']), last_ts=int(r['last_ts']), obs_count=int(r['queries']),
                           observed={'domain': clean(dom, 80), 'unique_names': n, 'entropy_bits': round(ent, 2), 'mean_length': round(avg_len, 1), 'txt_share': round(txt, 2), 'examples': [clean(x, 90) for x in names[:3]]},
                           evidence=[f"{n} distinct names under {clean(dom, 80)} queried by {r['src_ip']} within {ws // 60} minutes with {'; '.join(shape)}. These are tunnelling INDICATORS: some security and "
                                     "cloud products use similar names, and the log shows names only, not the data inside"]))
    return out


# ------------------------------------------------------------------ authentication
def auth_src_sql(db, table, ws):
    return f"""
SELECT src_ip, dst_host, service, toUInt32(toStartOfInterval(event_time, INTERVAL {int(ws)} SECOND)) AS w,
       countIf(outcome = 'failure') AS fails, countIf(outcome = 'success') AS succ, uniqExactIf(username, outcome = 'failure') AS accounts,
       toUInt32(min(event_time)) AS first_ts, toUInt32(max(event_time)) AS last_ts, toUInt32(minIf(event_time, outcome = 'success')) AS first_success,
       toUInt32(minIf(event_time, outcome = 'failure')) AS first_failure, groupUniqArrayIf(5)(username, outcome = 'failure') AS users
FROM `{db}`.`{table}` WHERE event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}}
GROUP BY src_ip, dst_host, service, w HAVING fails >= {{m_fail:UInt32}} OR accounts >= {{m_acc:UInt32}} ORDER BY fails DESC LIMIT {{limit:UInt32}}"""


def auth_account_sql(db, table, ws):
    return f"""
SELECT username, dst_host, service, toUInt32(toStartOfInterval(event_time, INTERVAL {int(ws)} SECOND)) AS w, count() AS fails, uniqExact(src_ip) AS sources,
       toUInt32(min(event_time)) AS first_ts, toUInt32(max(event_time)) AS last_ts
FROM `{db}`.`{table}` WHERE event_time >= {{t0:DateTime('UTC')}} AND event_time < {{t1:DateTime('UTC')}} AND outcome = 'failure'
GROUP BY username, dst_host, service, w HAVING sources >= {{m_src:UInt32}} AND fails >= {{m_src:UInt32}} * 2 ORDER BY sources DESC LIMIT {{limit:UInt32}}"""


def auth(reader, cfg, t0, t1, fmt):
    R, db, table, ws = cfg.rules, cfg.database, cfg.auth_table, cfg.window_sec
    p = {'t0': fmt(t0), 't1': fmt(t1), 'limit': 500}
    out = []
    for r in reader.query(auth_src_sql(db, table, ws), {**p, 'm_fail': min(R['auth_bruteforce']['min_failures'], R['auth_success_after_failures']['min_failures']), 'm_acc': R['auth_spraying']['min_accounts']}):
        f, a, src, w = int(r['fails']), int(r['accounts']), r['src_ip'], int(r['w'])
        tgt, svc = clean(r['dst_host'], 80), clean(r['service'], 30)
        base = dict(src_ip=src, dst_ip=tgt, asset=tgt, rule_version=VERSION, baseline_checked=False, first_ts=int(r['first_ts']), last_ts=int(r['last_ts']), obs_count=f)
        if f >= R['auth_bruteforce']['min_failures'] and a <= 3:
            out.append(Finding('rule', 'repeated_authentication_failures', 'inbound', 'src', src, w, ws, rule_id='auth_bruteforce', rule_strength=min(1.0, f / (8 * R['auth_bruteforce']['min_failures'])) * 0.85,
                               observed={'failures': f, 'accounts': a, 'service': svc, 'target': tgt}, evidence=[f"{f} failed {svc} logins from this source to {tgt} against {a} account(s) within {ws // 60} minutes "
                               f"(rule threshold {R['auth_bruteforce']['min_failures']}); outcomes are from the authentication log. Repeated failures from a user who forgot a password look the same: check the account and source"], **base))
        if a >= R['auth_spraying']['min_accounts'] and f >= a:
            out.append(Finding('rule', 'password_spraying_indicator', 'inbound', 'src', src, w, ws, rule_id='auth_spraying', rule_strength=min(1.0, a / (6 * R['auth_spraying']['min_accounts'])) * 0.85,
                               observed={'failures': f, 'accounts': a, 'service': svc, 'target': tgt}, evidence=[f"failed {svc} logins for {a} different accounts ({f} failures) from this source to {tgt} within {ws // 60} minutes "
                               f"(rule threshold {R['auth_spraying']['min_accounts']} accounts): one source trying many accounts is the shape of password spraying; a shared workstation or NAT address can look similar"], **base))
        mf = R['auth_success_after_failures']['min_failures']
        if int(r['succ']) >= 1 and f >= mf and int(r['first_success']) > int(r['first_failure']):
            n_before = reader.query(f"SELECT count() AS n FROM `{db}`.`{table}` WHERE event_time >= {{a:DateTime('UTC')}} AND event_time < {{b:DateTime('UTC')}} AND src_ip = {{s:String}} AND dst_host = {{d:String}} "
                                    f"AND service = {{v:String}} AND outcome = 'failure'", {'a': fmt(int(r['first_failure'])), 'b': fmt(int(r['first_success'])), 's': src, 'd': r['dst_host'], 'v': r['service']})
            nb = int(n_before[0]['n']) if n_before else 0
            if nb >= mf:
                out.append(Finding('rule', 'success_after_failures', 'inbound', 'src', src, w, ws, rule_id='auth_success_after_failures', rule_strength=min(1.0, nb / (8 * mf)) * 0.9,
                                   observed={'failures_before_success': nb, 'successes': int(r['succ']), 'service': svc, 'target': tgt}, evidence=[f"{nb} failed {svc} logins from this source to {tgt} were followed by a successful login "
                                   f"within {ws // 60} minutes. This is an observed SEQUENCE: it does not establish that the account was compromised (the user may simply have typed the password correctly on a later try); verify the account"], **base))
    for r in reader.query(auth_account_sql(db, table, ws), {**p, 'm_src': R['auth_distributed']['min_sources']}):
        tgt, svc, user = clean(r['dst_host'], 80), clean(r['service'], 30), clean(r['username'], 60)
        out.append(Finding('rule', 'distributed_account_targeting', 'inbound', 'asset', tgt, int(r['w']), ws, dst_ip=tgt, asset=tgt, rule_id='auth_distributed', rule_version=VERSION,
                           rule_strength=min(1.0, int(r['sources']) / (6 * R['auth_distributed']['min_sources'])) * 0.8, baseline_checked=False, first_ts=int(r['first_ts']), last_ts=int(r['last_ts']), obs_count=int(r['fails']),
                           observed={'account': user, 'failures': int(r['fails']), 'distinct_sources': int(r['sources']), 'service': svc},
                           evidence=[f"account '{user}' on {tgt} ({svc}) had {int(r['fails'])} failed logins from {int(r['sources'])} different sources within {ws // 60} minutes (rule threshold {R['auth_distributed']['min_sources']} sources). "
                                     "Many sources against one account is the shape of a distributed guessing attempt; shared egress addresses and monitoring probes can look similar"]))
    return out


# ------------------------------------------------------------------ entry point
def run(eng, t0, t1):
    """Runs every ENABLED source; a failing source is reported and skipped (never raises into scoring)."""
    from .engine import fmt
    status = eng.telemetry_status()
    out, errors = [], {}
    for src, fn in (('http', web), ('dns', dns), ('auth', auth)):
        if status.get(src, {}).get('status') != 'enabled':
            continue
        try:
            out += fn(eng.reader, eng.cfg, t0, t1, fmt)
        except ChError as e:
            errors[src] = str(e)[:200]
            log.error('%s detection skipped: %s', src, e)
    eng.metrics['applayer_errors'] = errors
    return out
