"""Administrator-managed rule tuning: threshold overrides, enable/disable and scoped allow-list entries.

Source of truth for what MAY be tuned is rules_catalog.json (bounds per parameter). Overrides arrive from ClickHouse (written through the console, audited there);
this module validates them AGAIN before use, so a bad or hand-written row can never push a threshold outside its bounds or touch an unknown parameter: the offending
override is ignored and reported, and the default stays in force. Nothing here weakens the firewall severity floor or touches the scoring guards."""
from __future__ import annotations
import ipaddress, json, os, time
from dataclasses import replace

CATALOG_PATH = os.path.join(os.path.dirname(__file__), 'rules_catalog.json')


def load_catalog(path=CATALOG_PATH):
    with open(path) as f:
        cat = json.load(f)
    return {r['id']: r for r in cat['rules']}


def validate_params(rule, params):
    """Returns (clean, errors). Only parameters listed for the rule are accepted; values must be numbers inside the catalogue bounds."""
    clean, errors = {}, []
    spec = {p['key']: p for p in rule['params']}
    for k, v in (params or {}).items():
        p = spec.get(k)
        if p is None:
            errors.append(f"{rule['id']}: unknown parameter {k!r}"); continue
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            errors.append(f"{rule['id']}.{k}: not a number"); continue
        if not (p['min'] <= v <= p['max']):
            errors.append(f"{rule['id']}.{k}={v} outside [{p['min']}, {p['max']}]"); continue
        clean[k] = int(v) if p['type'] == 'int' else float(v)
    return clean, errors


def effective(cfg, rows, catalog=None):
    """(new_cfg, disabled_rule_ids, errors). `rows` are the newest override per rule (enabled flag + JSON params)."""
    catalog = catalog or load_catalog()
    rules = {k: dict(v) for k, v in cfg.rules.items()}
    campaign = dict(cfg.campaign)
    disabled, errors = set(), []
    for r in rows:
        rule = catalog.get(r.get('rule_id'))
        if rule is None:
            errors.append(f"unknown rule {r.get('rule_id')!r}"); continue
        try:
            params = json.loads(r.get('params') or '{}')
            if not isinstance(params, dict):
                raise ValueError('params is not an object')
        except (ValueError, TypeError) as e:
            errors.append(f"{rule['id']}: unreadable params ({e})"); continue
        clean, errs = validate_params(rule, params)
        errors += errs
        spec = {p['key']: p for p in rule['params']}
        for k, v in clean.items():
            (rules.setdefault(rule['id'], {}) if spec[k]['target'] == 'rules' else campaign)[k] = v
        if not int(r.get('enabled', 1)):
            disabled.add(rule['id'])
    return replace(cfg, rules=rules, campaign=campaign), disabled, errors


def _net(v):
    try:
        return ipaddress.ip_network(v, strict=False)
    except ValueError:
        return None


class Allowlist:
    """Scoped, expiring exceptions. An entry names a rule (or '*'), an entity (source address, asset address, or CIDR), a reason and an expiry; there is no permanent
    allow-list. A match does not delete the detection: it is stored with status 'suppressed' (visible, searchable, not notified)."""

    def __init__(self, rows, now=None):
        now = now or time.time()
        self.entries = []
        for r in rows:
            if int(r.get('deleted', 0)):
                continue
            exp = r.get('expires_at')
            if exp in (None, '', 0, '0') or float(exp) <= now:
                continue                                  # no expiry or expired: not honoured
            et, ent = r.get('entity_type'), str(r.get('entity', '')).strip()
            net = _net(ent) if et == 'cidr' else None
            if et == 'cidr' and net is None:
                continue
            self.entries.append((r.get('allow_id'), r.get('rule_id') or '*', et, ent, net))

    def match(self, d):
        """`d` is a detection dict (rule_id, category, entity, src_ip, dst_ip, asset). Returns the allow_id that covers it, or None."""
        addrs = [a for a in (d.get('entity'), d.get('src_ip'), d.get('asset')) if a]
        for allow_id, rid, et, ent, net in self.entries:
            if rid != '*' and rid != d.get('rule_id') and rid != d.get('category'):
                continue
            if et == 'src' and (d.get('src_ip') == ent or (d.get('entity_type') == 'src' and d.get('entity') == ent)):
                return allow_id
            if et == 'asset' and (d.get('asset') == ent or (d.get('entity_type') == 'asset' and d.get('entity') == ent)):
                return allow_id
            if et == 'cidr' and net is not None:
                for a in addrs:
                    try:
                        if ipaddress.ip_address(a) in net:
                            return allow_id
                    except ValueError:
                        continue
        return None
