"""python -m ndr_ml <command>
  check                         verify configuration, connectivity, required columns
  serve                         run the incremental scorer (health on NDR_ML_HEALTH_PORT)
  backfill --days N             features + relationships for history, sets the checkpoint
  baselines --days N            rebuild per-asset and population baselines
  train [--days N] [--if-requested]   train candidates, evaluate, promote only if they pass
  replay --from ISO --to ISO    score history without writing detections; prints a report
  train-supervised              train the attack classifier from analyst-reviewed detections (refuses without enough labels)
  rollback --model POP [--version V]  re-activate the last verified retired model (audited in the registry)
  drift                         compare the last 24 h of features with each active model's training data
  migrate                       apply db/migrations as the migrator identity (python -m ndr_ml.migrate)"""
from __future__ import annotations
import argparse, json, logging, sys, time
from datetime import datetime, timezone

from .config import Config, ConfigError


def main(argv=None):
    ap = argparse.ArgumentParser(prog='ndr_ml')
    ap.add_argument('cmd', choices=['check', 'serve', 'backfill', 'baselines', 'train', 'replay', 'drift', 'rollback', 'train-supervised'])
    ap.add_argument('--days', type=float); ap.add_argument('--from', dest='t0'); ap.add_argument('--to', dest='t1'); ap.add_argument('--if-requested', action='store_true'); ap.add_argument('--model'); ap.add_argument('--version')
    a = ap.parse_args(argv)
    try:
        cfg = Config.from_env()
    except ConfigError as e:
        print(f'configuration error: {e}', file=sys.stderr); return 2
    logging.basicConfig(level=cfg.log_level, format='{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}')
    from .engine import Engine, InsufficientHistory
    eng = Engine(cfg)
    now = int(time.time())
    iso = lambda s: int(datetime.fromisoformat(s).replace(tzinfo=timezone.utc).timestamp())
    if a.cmd == 'check':
        cols = eng.check_schema(); print(f'ok: {len(cols)} traffic columns, required columns present'); print('watermark:', eng.get_state('score', 'watermark')); return 0
    if a.cmd == 'serve':
        from .service import serve; serve(eng); return 0
    days = a.days or cfg.lookback_days
    wm = (now - cfg.watermark_lag_sec) // cfg.window_sec * cfg.window_sec
    learn_end = wm - cfg.baseline_holdout_sec
    if a.cmd == 'backfill':
        eng.backfill(wm - int(days * 86400), wm); return 0
    if a.cmd == 'baselines':
        try:
            print(eng.build_baselines(learn_end - int(days * 86400), learn_end), 'baseline rows')
        except InsufficientHistory as e:
            print(f'not built: {e}', file=sys.stderr); return 3
        return 0
    if a.cmd == 'train':
        if a.if_requested:
            req = eng.writer.query(f'SELECT max(toUInt32(created_at)) AS t FROM `{cfg.database}`.ndr_ml_commands WHERE command = \'retrain\'')
            done = eng.get_state('train', 'last_request_handled')
            if not req or not req[0]['t'] or (done and int(req[0]['t']) <= int(done)):
                print('no pending retrain request'); return 0
            eng.set_state('train', 'last_request_handled', req[0]['t'])
        print(json.dumps(eng.train(learn_end - int(days * 86400), learn_end), indent=2, default=str)); return 0
    if a.cmd == 'train-supervised':
        from .classify_ops import train_supervised
        res = train_supervised(eng); print(json.dumps(res, indent=2, default=str)); return 0 if res['status'] != 'error' else 1
    if a.cmd == 'rollback':
        from . import model as M
        from . import clustering as CL, supervised as SV
        valid = sorted(list(M.POPULATIONS) + [CL.name(p) for p in M.POPULATIONS] + [SV.MODEL_NAME])
        if a.model not in valid:
            print(f'--model must be one of {valid}', file=sys.stderr); return 2
        try:
            v = eng.store.rollback(a.model, 'operator rollback via CLI', a.version)
        except M.ModelError as e:
            print(f'not rolled back: {e}', file=sys.stderr); return 3
        eng.models_loaded_at = 0.0
        print(f'{a.model}: active model is now {v}'); return 0
    if a.cmd == 'drift':
        print(json.dumps(eng.measure_drift(), indent=2, default=str)); return 0
    if a.cmd == 'replay':
        from .replay import replay; return replay(eng, iso(a.t0), iso(a.t1))


if __name__ == '__main__':
    sys.exit(main())
