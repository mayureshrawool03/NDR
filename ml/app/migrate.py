"""Applies db/migrations/V*.sql in order as the migrator identity. Each file is applied once; its SHA-256 is recorded and a changed file is refused."""
from __future__ import annotations
import hashlib, os, re, sys
from .chclient import ChClient

DIR = os.path.join(os.path.dirname(__file__), '..', 'db', 'migrations')


def statements(sql):
    return [s.strip() for s in re.split(r';\s*(?:\n|$)', sql) if s.strip() and not all(l.strip().startswith('--') or not l.strip() for l in s.splitlines())]


def run(ch: ChClient, db: str, directory=DIR):
    files = sorted(f for f in os.listdir(directory) if re.match(r'V\d+__.+\.sql$', f))
    ch.execute(open(os.path.join(directory, files[0])).read().strip())          # V001 creates the bookkeeping table
    applied = {int(r['version']): r['checksum'] for r in ch.query(f'SELECT version, checksum FROM `{db}`.ndr_ml_schema_migrations')}
    done = 0
    for f in files:
        v = int(re.match(r'V(\d+)', f).group(1))
        text = open(os.path.join(directory, f)).read()
        sha = hashlib.sha256(text.encode()).hexdigest()
        if v in applied:
            if applied[v] != sha:
                raise SystemExit(f'{f} changed after it was applied; add a new migration instead')
            continue
        for st in statements(text):
            ch.execute(st)
        ch.insert('ndr_ml_schema_migrations', [{'version': v, 'name': f, 'checksum': sha}])
        print('applied', f)
        done += 1
    print(f'{done} migration(s) applied')


def main():
    e = os.environ
    ch = ChClient(e['CH_URL'], e['CH_ML_MIGRATOR_USER'], e['CH_ML_MIGRATOR_PASSWORD'], e.get('CH_DATABASE', 'network-logs'), role='migrator')
    run(ch, e.get('CH_DATABASE', 'network-logs'))


if __name__ == '__main__':
    sys.exit(main())
