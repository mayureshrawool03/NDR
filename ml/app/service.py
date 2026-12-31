"""Long-running scorer with health endpoints. /healthz = the loop is alive, /readyz = bootstrapped and ClickHouse reachable, /metrics = Prometheus text.
Degraded states (ClickHouse down, no checkpoint, no active model) are reported, never replaced by fake output."""
from __future__ import annotations
import json, logging, signal, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .chclient import ChError
from .engine import Engine, NotBootstrapped

log = logging.getLogger('ndr_ml.service')


class State:
    def __init__(self):
        self.tick = time.time(); self.ready = False; self.reason = 'starting'; self.stop = threading.Event()


def make_handler(engine: Engine, st: State):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype='application/json'):
            b = body.encode(); self.send_response(code); self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)

        def do_GET(self):
            m = engine.metrics
            if self.path == '/healthz':
                alive = time.time() - st.tick < max(300, 5 * engine.cfg.score_interval_sec)
                self._send(200 if alive else 503, json.dumps({'alive': alive}))
            elif self.path == '/readyz':
                self._send(200 if st.ready else 503, json.dumps({'ready': st.ready, 'reason': st.reason, 'missing_models': m['missing_models'], 'lag_sec': m['lag_sec'], 'last_error': m['last_error'][:200]}))
            elif self.path == '/metrics':
                lines = [f'ndr_ml_processing_lag_seconds {m["lag_sec"] if m["lag_sec"] is not None else "NaN"}', f'ndr_ml_last_success_timestamp {m["last_success_ts"] or 0}',
                         f'ndr_ml_last_run_duration_ms {m["last_duration_ms"] or 0}', f'ndr_ml_runs_total{{ok="true"}} {m["runs_ok"]}', f'ndr_ml_runs_total{{ok="false"}} {m["runs_failed"]}',
                         f'ndr_ml_detections_written_total {m["detections_written"]}', f'ndr_ml_missing_models {len(m["missing_models"])}', f'ndr_ml_rules_disabled {m["rules_disabled"]}', f'ndr_ml_rules_overridden {m["rules_overridden"]}', f'ndr_ml_allowlist_entries {m["allowlist_entries"]}', f'ndr_ml_rules_error {1 if m["rules_error"] else 0}', f'ndr_ml_ready {1 if st.ready else 0}']
                self._send(200, '\n'.join(lines) + '\n', 'text/plain; version=0.0.4')
            else:
                self._send(404, '{}')
    return H


def serve(engine: Engine):
    cfg, st = engine.cfg, State()
    srv = ThreadingHTTPServer(('0.0.0.0', cfg.health_port), make_handler(engine, st))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: st.stop.set())
    backoff = 1
    while not st.stop.is_set():
        st.tick = time.time()
        try:
            engine.check_schema() if not st.ready else None
            r = engine.step()
            st.ready, st.reason, backoff = True, 'ok' if not engine.metrics['missing_models'] else 'degraded: no active model for ' + ','.join(engine.metrics['missing_models']), 1
            if r:
                log.info('scored %s', r)
            try:
                engine.process_backtests()                # after scoring, one request per loop; never allowed to affect scoring
            except Exception:
                log.exception('backtest processing failed')
            try:
                from .classify_ops import process_rollbacks
                process_rollbacks(engine)                 # audited operator requests; a refusal is recorded, never raised into scoring
            except Exception:
                log.exception('rollback processing failed')
        except NotBootstrapped as e:
            st.ready, st.reason = False, str(e); log.error('%s', e)
        except ChError as e:
            st.ready, st.reason = False, f'ClickHouse: {e}'; log.error('%s', e)
            backoff = min(backoff * 2, 300)
        except Exception as e:                       # keep the loop alive; the failure is visible on /readyz and /metrics
            st.ready, st.reason = False, f'error: {e}'; log.exception('unexpected error')
            backoff = min(backoff * 2, 300)
        st.stop.wait(max(engine.cfg.score_interval_sec, backoff))
    log.info('shutting down'); srv.shutdown()
