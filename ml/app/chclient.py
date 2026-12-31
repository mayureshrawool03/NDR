"""Minimal ClickHouse HTTP client with bound parameters, bounded retries and an explicit identity (reader or writer).
It never invents data: a failure raises ChError and the caller reports degraded state."""
from __future__ import annotations
import json, logging, time, urllib.error, urllib.parse, urllib.request

log = logging.getLogger('ndr_ml.ch')


class ChError(RuntimeError):
    def __init__(self, msg, code=None, transient=False):
        super().__init__(msg)
        self.code, self.transient = code, transient


_TRANSIENT_CODES = {'159', '209', '210', '241', '242', '252', '425', '999'}   # timeout, socket, memory, too many parts, keeper


class ChClient:
    def __init__(self, url, user, password, database, timeout_sec=60, max_memory_bytes=3_000_000_000, readonly=False, retries=3, role='ch'):
        self.url, self.user, self.password, self.database = url, user, password, database
        self.timeout, self.max_memory, self.readonly, self.retries, self.role = timeout_sec, max_memory_bytes, readonly, retries, role

    def _post(self, sql, params=None, body=None, settings=None):
        q = {'database': self.database, 'max_execution_time': str(self.timeout), 'max_memory_usage': str(self.max_memory),
             'max_bytes_before_external_group_by': str(self.max_memory // 2), 'output_format_json_quote_64bit_integers': '0',
             'date_time_input_format': 'best_effort'}
        if self.readonly:
            q['readonly'] = '2'
        q.update(settings or {})
        for k, v in (params or {}).items():
            q[f'param_{k}'] = str(v).replace('\\', '\\\\').replace('\t', '\\t').replace('\n', '\\n')
        if body is not None:
            q['query'] = sql
            data = body
        else:
            data = sql.encode()
        req = urllib.request.Request(f'{self.url}/?{urllib.parse.urlencode(q)}', data=data, method='POST',
                                     headers={'X-ClickHouse-User': self.user, 'X-ClickHouse-Key': self.password})
        last = None
        for attempt in range(self.retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout + 15) as r:
                    return r.read()
            except urllib.error.HTTPError as e:
                text = e.read().decode('utf-8', 'replace')
                code = (text.split('Code: ')[1].split('.')[0] if 'Code: ' in text else None)
                # never log the SQL or credentials; the server message only
                last = ChError(f'ClickHouse {self.role} error {e.code} code={code}: {" ".join(text.split())[:300]}', code, code in _TRANSIENT_CODES or e.code in (502, 503, 504))
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                last = ChError(f'ClickHouse {self.role} unreachable: {e}', None, True)
            if not last.transient or attempt == self.retries:
                raise last
            delay = min(30, 2 ** attempt)
            log.warning('transient ClickHouse error, retry %d/%d in %ss: %s', attempt + 1, self.retries, delay, last)
            time.sleep(delay)
        raise last  # pragma: no cover

    def query(self, sql, params=None, settings=None):
        """SELECT returning a list of dict rows. Values are bound parameters ({name:Type}); never interpolate untrusted text."""
        out = self._post(sql + '\nFORMAT JSON', params, settings=settings)
        return json.loads(out)['data']

    def execute(self, sql, params=None):
        self._post(sql, params)

    def insert(self, table, rows, columns=None):
        """Batch INSERT as JSONEachRow. Table names are validated identifiers, never user input."""
        if not rows:
            return 0
        cols = f' ({", ".join(columns)})' if columns else ''
        body = '\n'.join(json.dumps(r, default=str, separators=(',', ':')) for r in rows).encode()
        self._post(f'INSERT INTO `{self.database}`.`{table}`{cols} FORMAT JSONEachRow', body=body, settings={'input_format_skip_unknown_fields': '1'})
        return len(rows)
