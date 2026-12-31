#!/usr/bin/env python3
"""Ship firewall logs to Kafka (Strimzi cluster in k8s, namespace kafka-wazuh).

Sources:
  --file PATH        tail a log file (handles rotation)
  --dir PATH         tail all files under a directory (--glob "*.log" to filter)
  --syslog-port N    listen for syslog on UDP N (point the firewall at this host)
  --traffic-file P / --threat-file P / --system-file P / --config-file P
                     ship several log types from one process (one file each, one thread each);
                     any subset of the flags starts just those streams. Can't be combined with --file/--dir/--syslog-port.

Traffic and threat lines are wrapped as JSON and sent as-is to the topic:
  {"timestamp": ..., "source": ..., "host": ..., "message": "<raw line>"}

System and config lines are parsed (Palo Alto CSV) and routed BY CONTENT, whichever file they came from:
  - 4th CSV field == SYSTEM          -> system topic  (firewall-system-logs)
  - a field starting with /config/   -> config topic  (firewall-config-logs)
  - anything else / malformed        -> "<topic>-dlq" with the error and the raw line (never dropped)
  The JSON keeps the envelope above ("message" is the untouched raw record) and adds the parsed fields.
  Kafka key = firewall device name when known, else the shipping host.

Log types (--log-type, default traffic) pick the Kafka topic and, if no source is given, the directory:
  traffic -> topic firewall-traffic-logs   dir /var/log/firewall/traffic
  threat  -> topic firewall-threat-logs    dir /var/log/firewall/threat
  system  -> topics --system-topic/--config-topic   dir /var/log/firewall/system
  config  -> topics --system-topic/--config-topic   dir /var/log/firewall/config

Install:  pip install confluent-kafka
Examples:
  python3 firewall_to_kafka.py --file /var/log/firewall.log
  python3 firewall_to_kafka.py --syslog-port 5514
  python3 firewall_to_kafka.py --log-type threat                      # tails /var/log/firewall/threat
  python3 firewall_to_kafka.py --log-type threat --dir /var/log/firewall/threat --glob "threat*"
  python3 firewall_to_kafka.py --log-type system --file /var/log/firewall/system/system.log
  python3 firewall_to_kafka.py --traffic-file /var/log/firewall/traffic/traffic.log \\
                               --threat-file /var/log/firewall/threat/threat.log \\
                               --system-file /var/log/firewall/system/system.log \\
                               --config-file /var/log/firewall/config/config.log   # all four, one process
"""
import argparse
import csv
import glob
import json
import os
import re
import socket
import sys
import threading
import time
from datetime import datetime, timezone

from confluent_kafka import Producer

# External bootstrap LoadBalancer from `kubectl get svc -n kafka-wazuh`
DEFAULT_BOOTSTRAP = "10.40.100.243:9094"
DEFAULT_TOPIC = "firewall-traffic-logs"
DLQ_TOPIC = "firewall-traffic-logs-dlq"

# Per log type: Kafka topic, DLQ topic, default directory when no --file/--dir/--syslog-port is given.
# For system/config the topics are only defaults: override with --system-topic/--config-topic
# (or KAFKA_SYSTEM_TOPIC / KAFKA_CONFIG_TOPIC); the DLQ is then "<topic>-dlq".
LOG_TYPES = {
    "traffic": {"topic": DEFAULT_TOPIC, "dlq": DLQ_TOPIC, "dir": "/var/log/firewall/traffic"},
    "threat": {"topic": "firewall-threat-logs", "dlq": "firewall-threat-logs-dlq", "dir": "/var/log/firewall/threat"},
    "system": {"topic": "firewall-system-logs", "dlq": "firewall-system-logs-dlq", "dir": "/var/log/firewall/system"},
    "config": {"topic": "firewall-config-logs", "dlq": "firewall-config-logs-dlq", "dir": "/var/log/firewall/config"},
}
# Log types whose lines are parsed and routed by content (see parse_event) instead of sent as-is.
EVENT_TYPES = ("system", "config")


def build_producer(args):
    conf = {
        "bootstrap.servers": args.bootstrap,
        "client.id": f"firewall-log-shipper-{args.log_type}",
        "acks": "all",
        "enable.idempotence": True,
        "compression.type": "lz4",
        "linger.ms": 50,
        "batch.size": 262144,
        "retries": 10,
    }
    # Match whatever the Strimzi external listener (port 9094) uses.
    if args.security_protocol:
        conf["security.protocol"] = args.security_protocol
    if args.ca_file:
        conf["ssl.ca.location"] = args.ca_file
    if args.sasl_user:
        conf.update({
            "sasl.mechanism": args.sasl_mechanism,
            "sasl.username": args.sasl_user,
            "sasl.password": os.environ.get("KAFKA_PASSWORD", ""),
        })
    return Producer(conf)


# Per-topic counters so failures are visible (printed by run_both's stats line).
STATS = {}
STATS_LOCK = threading.Lock()


def _count(topic, key):
    with STATS_LOCK:
        STATS.setdefault(topic, {"queued": 0, "delivered": 0, "failed": 0})[key] += 1


def delivery_cb(err, msg):
    topic = msg.topic() if msg is not None else "?"
    if err is not None:
        _count(topic, "failed")
        key = msg.key() if msg is not None else None
        print(f"delivery failed: topic={topic} key={key!r}: {err}", file=sys.stderr)
    else:
        _count(topic, "delivered")


def _produce(producer, topic, key, value):
    """Queue one message (bytes key/value); drain and retry once if the local queue is full."""
    try:
        producer.produce(topic, value=value, key=key, on_delivery=delivery_cb)
    except BufferError:
        producer.poll(1)  # local queue full, drain then retry
        producer.produce(topic, value=value, key=key, on_delivery=delivery_cb)
    _count(topic, "queued")
    producer.poll(0)


def send(producer, topic, source, host, line):
    line = line.rstrip("\r\n")
    if not line:
        return
    payload = json.dumps({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "host": host,
        "message": line,
    })
    _produce(producer, topic, host.encode(), payload.encode())


# --------------------------------------------------------------------------------------
# System / config log parsing (Palo Alto CSV)
# --------------------------------------------------------------------------------------
class ParseError(Exception):
    """Record can't be classified/parsed; it is sent to the DLQ with this message."""


ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})$")
PRI_RE = re.compile(r"^<\d{1,3}>")
ENTRY_RE = re.compile(r"entry\[@name='([^']*)'\]")
SYSTEM_MIN_FIELDS = 15   # need at least up to the description
SYSTEM_FIELDS = 26       # full layout of the sample record


def parse_iso(s):
    """ISO-8601 with a UTC offset -> aware datetime, else None."""
    if not s or not ISO_RE.match(s):
        return None
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)  # +0530 -> +05:30 (fromisoformat < 3.11)
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return None


def parse_generated(s):
    """PAN 'YYYY/MM/DD HH:MM:SS' (no timezone) -> naive datetime, else None."""
    try:
        return datetime.strptime(s, "%Y/%m/%d %H:%M:%S")
    except (TypeError, ValueError):
        return None


def fmt_utc(dt):
    """'YYYY-MM-DD HH:MM:SS.mmm' in UTC (parses directly into ClickHouse DateTime64(3, 'UTC'))."""
    u = dt.astimezone(timezone.utc)
    return u.strftime("%Y-%m-%d %H:%M:%S.") + f"{u.microsecond // 1000:03d}"


def fmt_offset(dt):
    mins = int(dt.utcoffset().total_seconds() // 60)
    sign = "+" if mins >= 0 else "-"
    mins = abs(mins)
    return f"{sign}{mins // 60:02d}:{mins % 60:02d}"


def _f(fields, i):
    """Field i stripped, or None if missing/empty."""
    if i < len(fields):
        return fields[i].strip() or None
    return None


def _int(fields, i, name, warnings):
    v = _f(fields, i)
    if v is None:
        return None
    if v.isdigit():
        return int(v)
    warnings.append(f"{name} not numeric: {v!r}")
    return None


def _hires(fields, idx):
    """High-res timestamp: the expected position if it is ISO-8601, else the last ISO-looking field."""
    v = _f(fields, idx)
    if v and ISO_RE.match(v):
        return v
    for f in reversed(fields):
        if ISO_RE.match(f.strip()):
            return f.strip()
    return None


def _resolve_time(hires_raw, header_dt, generated_raw, warnings):
    """Best event time as (aware datetime or None, source label)."""
    dt = parse_iso(hires_raw)
    if dt is not None:
        return dt, "high_res"
    if hires_raw:
        warnings.append(f"unparseable high-res timestamp {hires_raw!r}")
    if header_dt is not None:
        return header_dt, "syslog_header"
    gen = parse_generated(generated_raw)
    if gen is not None:
        warnings.append("no timezone offset available; generated time assumed UTC")
        return gen.replace(tzinfo=timezone.utc), "generated_time_assumed_utc"
    return None, "none"


def parse_event(line):
    """Parse one system/config record. Returns a dict of fields (always the same keys) or raises ParseError.

    Classification looks at the record structure only: type field == SYSTEM -> system; otherwise a
    field starting with /config/ -> config. The SYSTEM description text is never used to decide.
    """
    try:
        fields = next(csv.reader([line], strict=True))
    except (csv.Error, StopIteration) as e:
        raise ParseError(f"CSV parse error: {e}")
    if len(fields) < 4:
        raise ParseError(f"too few CSV fields ({len(fields)})")

    # Optional syslog header glued to the first CSV field: "[<PRI>]<time> <host> 1,..."
    first = PRI_RE.sub("", fields[0])
    tokens = first.split()
    header = header_host = None
    header_dt = None
    if len(tokens) > 1:
        header = " ".join(tokens[:-1])
        header_host = tokens[-2]
        header_dt = parse_iso(tokens[0])
        fields[0] = tokens[-1]

    warnings = []
    rec = {
        "event_class": None, "event_time": None, "event_time_offset": None, "event_time_source": None,
        "device": None, "serial_number": None, "event_type": None, "subtype": None, "event_id": None,
        "module": None, "severity": None, "description": None, "object": None, "vsys": None,
        "seqno": None, "action_flags": None, "config_path": None, "config_object": None,
        "record_name": None, "syslog_header": header, "parse_warnings": warnings,
    }

    if fields[3].strip() == "SYSTEM":
        if len(fields) < SYSTEM_MIN_FIELDS:
            raise ParseError(f"SYSTEM record has {len(fields)} fields, need at least {SYSTEM_MIN_FIELDS}")
        if len(fields) < SYSTEM_FIELDS:
            warnings.append(f"expected {SYSTEM_FIELDS} fields, got {len(fields)}")
        dt, src = _resolve_time(_hires(fields, 25), header_dt, _f(fields, 6), warnings)
        rec.update({
            "event_class": "system", "event_type": "SYSTEM",
            "serial_number": _f(fields, 2), "subtype": _f(fields, 4), "vsys": _f(fields, 7),
            "event_id": _f(fields, 8), "object": _f(fields, 9), "module": _f(fields, 12),
            "severity": _f(fields, 13), "description": _f(fields, 14),
            "seqno": _int(fields, 15, "seqno", warnings), "action_flags": _f(fields, 16),
            "device": _f(fields, 22) or header_host,
        })
        if _f(fields, 22) is None and header_host is None:
            warnings.append("no device name")
    else:
        idx = next((i for i, f in enumerate(fields) if i > 0 and f.startswith("/config/")), None)
        if idx is None:
            raise ParseError(f"not a SYSTEM record (type field {fields[3]!r}) and no /config/ path found")
        path = fields[idx].strip()
        if idx == 13:  # layout of the supplied example
            dt, src = _resolve_time(_hires(fields, 12), header_dt, None, warnings)
            rec.update({
                "record_name": _f(fields, 0), "seqno": _int(fields, 1, "seqno", warnings),
                "action_flags": _f(fields, 2), "device": _f(fields, 8) or header_host,
            })
        else:
            warnings.append(f"unrecognized config layout (path at field {idx}); only path/time extracted")
            dt, src = _resolve_time(_hires(fields, -1), header_dt, None, warnings)
            rec["device"] = header_host
        entries = ENTRY_RE.findall(path)
        rec.update({
            "event_class": "config", "event_type": "CONFIG", "config_path": path,
            "config_object": entries[-1] if entries else None,
        })
        if not entries:
            warnings.append("config path has no entry[@name='...']")

    if dt is not None:
        rec["event_time"] = fmt_utc(dt)
        rec["event_time_offset"] = fmt_offset(dt)
    rec["event_time_source"] = src
    return rec


def dlq_topic(args, stream):
    return (args.system_topic if stream == "system" else args.config_topic) + "-dlq"


def send_dlq(producer, args, stream, source, host, line, reason):
    topic = dlq_topic(args, stream)
    print(f"[{stream}] unparseable record from {source} -> {topic}: {reason}: {line[:200]!r}",
          file=sys.stderr, flush=True)
    payload = json.dumps({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "host": host,
        "error": reason,
        "message": line,
    })
    _produce(producer, topic, host.encode(), payload.encode())


def send_event(producer, args, source, host, line, stream):
    """Parse a system/config line and publish it to the matching topic (or the DLQ if it can't be parsed)."""
    line = line.rstrip("\r\n")
    if not line:
        return
    try:
        rec = parse_event(line)
    except ParseError as e:
        send_dlq(producer, args, stream, source, host, line, str(e))
        return
    except Exception as e:  # noqa: BLE001 - a parser bug must not lose the record
        send_dlq(producer, args, stream, source, host, line, f"unexpected parser error: {e!r}")
        return

    now = datetime.now(timezone.utc)
    if rec["event_time"] is None:  # keep time-based queries working; flagged by event_time_source
        rec["event_time"] = fmt_utc(now)
        rec["event_time_source"] = "ingest_time"
        rec["parse_warnings"].append("no usable event time; ingest time used")
    if rec["parse_warnings"]:
        print(f"[{rec['event_class']}] parse warnings from {source}: {rec['parse_warnings']}",
              file=sys.stderr, flush=True)
    topic = args.system_topic if rec["event_class"] == "system" else args.config_topic
    payload = {"timestamp": now.isoformat(), "source": source, "host": host, "message": line}
    payload.update(rec)
    key = (rec["device"] or host).encode()
    _produce(producer, topic, key, json.dumps(payload).encode())


def emit(producer, args, source, host, line):
    """Single-source modes: send as-is (traffic/threat) or parse and route (system/config)."""
    if args.log_type in EVENT_TYPES:
        send_event(producer, args, source, host, line, args.log_type)
    else:
        send(producer, args.topic, source, host, line)


def tail_file(path):
    """Yield new lines, surviving log rotation/truncation."""
    f = open(path, "r", errors="replace")
    f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino
    while True:
        line = f.readline()
        if line:
            yield line
            continue
        time.sleep(0.5)
        try:
            st = os.stat(path)
        except FileNotFoundError:
            continue
        if st.st_ino != inode or st.st_size < f.tell():
            f.close()
            f = open(path, "r", errors="replace")
            inode = os.fstat(f.fileno()).st_ino


def run_file(producer, args):
    host = socket.gethostname()
    for line in tail_file(args.file):
        emit(producer, args, "file:" + args.file, host, line)


SKIP_EXT = (".gz", ".bz2", ".xz", ".zip", ".zst")


def scan_dir(root, pattern, max_age):
    """Return recently-modified, uncompressed files under root matching pattern."""
    now = time.time()
    found = []
    for path in glob.glob(os.path.join(root, "**", pattern), recursive=True):
        if path.endswith(SKIP_EXT) or not os.path.isfile(path):
            continue
        try:
            if now - os.stat(path).st_mtime <= max_age:
                found.append(path)
        except OSError:
            pass
    return found


def run_dir(producer, args):
    """Tail every matching file under a directory, picking up new/rotated files."""
    host = socket.gethostname()
    max_age = args.max_age_hours * 3600
    tracked = {}  # path -> [file, inode]
    first_scan = True
    last_scan = 0.0
    while True:
        if time.time() - last_scan >= args.rescan_secs:
            last_scan = time.time()
            for path in scan_dir(args.dir, args.glob, max_age):
                if path in tracked:
                    continue
                try:
                    f = open(path, "r", errors="replace")
                except OSError as e:
                    print(f"cannot open {path}: {e}", file=sys.stderr)
                    continue
                # existing files at startup: only new lines; files created later: from the start
                if first_scan:
                    f.seek(0, os.SEEK_END)
                tracked[path] = [f, os.fstat(f.fileno()).st_ino]
                print(f"tailing {path}")
            first_scan = False

        got_data = False
        for path in list(tracked):
            f, inode = tracked[path]
            for _ in range(5000):  # cap per file so one busy log can't starve the rest
                line = f.readline()
                if not line:
                    break
                got_data = True
                emit(producer, args, "file:" + path, host, line)
            try:
                st = os.stat(path)
            except FileNotFoundError:
                f.close()
                del tracked[path]
                continue
            if st.st_ino != inode or st.st_size < f.tell():  # rotated / truncated
                f.close()
                f = open(path, "r", errors="replace")
                tracked[path] = [f, os.fstat(f.fileno()).st_ino]
        if not got_data:
            time.sleep(0.5)


def run_syslog(producer, args):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", args.syslog_port))
    print(f"listening for syslog on udp/{args.syslog_port}")
    while True:
        data, (addr, _) = sock.recvfrom(65535)
        emit(producer, args, "syslog", addr, data.decode(errors="replace"))


def run_both(producer, args):
    """One thread per log type, each tailing its own file into its own topic(s). If any stream dies the
    process exits non-zero (systemd restarts it) instead of silently shipping only some types."""
    streams = [(t, f) for t, f in (("traffic", args.traffic_file), ("threat", args.threat_file),
                                   ("system", args.system_file), ("config", args.config_file)) if f]
    failed = threading.Event()
    host = socket.gethostname()

    def worker(log_type, path):
        if log_type in EVENT_TYPES:
            dest = f"{args.system_topic} / {args.config_topic}"
        else:
            dest = LOG_TYPES[log_type]["topic"]
        try:
            while not os.path.exists(path):
                print(f"[{log_type}] waiting for {path}", flush=True)
                time.sleep(5)
            print(f"[{log_type}] tailing {path} -> {dest}", flush=True)
            for line in tail_file(path):
                if log_type in EVENT_TYPES:
                    send_event(producer, args, "file:" + path, host, line, log_type)
                else:
                    send(producer, dest, "file:" + path, host, line)
        except Exception as e:  # noqa: BLE001 - report, then let the main thread exit non-zero
            print(f"[{log_type}] stream died: {e!r}", file=sys.stderr, flush=True)
            failed.set()

    for t, f in streams:
        threading.Thread(target=worker, args=(t, f), daemon=True).start()
    last = time.time()
    while not failed.is_set():
        time.sleep(0.5)
        producer.poll(0)
        if time.time() - last >= args.stats_secs:
            last = time.time()
            with STATS_LOCK:
                for topic, c in sorted(STATS.items()):
                    print(f"[stats] {topic} queued={c['queued']} delivered={c['delivered']} failed={c['failed']}", flush=True)
    return 1


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--log-type", choices=sorted(LOG_TYPES), default="traffic",
                   help="which firewall log this shipper carries; selects topic and default directory (default: traffic)")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--file")
    src.add_argument("--dir", help="tail all files under this directory (recursive)")
    src.add_argument("--syslog-port", type=int)
    p.add_argument("--traffic-file", help="ship traffic logs from this file (use with/without the other *-file flags)")
    p.add_argument("--threat-file", help="ship threat logs from this file (use with/without the other *-file flags)")
    p.add_argument("--system-file", help="ship system (and config) logs from this file; routed by content")
    p.add_argument("--config-file", help="ship config (and system) logs from this file; routed by content")
    p.add_argument("--stats-secs", type=float, default=60, help="multi-file mode: stats line interval")
    p.add_argument("--glob", default="*", help="file name pattern for --dir (default: *)")
    p.add_argument("--max-age-hours", type=float, default=24,
                   help="--dir: ignore files not modified within this many hours (default 24)")
    p.add_argument("--rescan-secs", type=float, default=10,
                   help="--dir: how often to look for new files (default 10)")
    p.add_argument("--bootstrap", default=os.environ.get("KAFKA_BOOTSTRAP", DEFAULT_BOOTSTRAP))
    p.add_argument("--topic", default=None,
                   help="override the topic chosen by --log-type (traffic/threat only)")
    p.add_argument("--system-topic", default=os.environ.get("KAFKA_SYSTEM_TOPIC", LOG_TYPES["system"]["topic"]),
                   help="topic for SYSTEM records (env KAFKA_SYSTEM_TOPIC, default %(default)s); DLQ is <topic>-dlq")
    p.add_argument("--config-topic", default=os.environ.get("KAFKA_CONFIG_TOPIC", LOG_TYPES["config"]["topic"]),
                   help="topic for config records (env KAFKA_CONFIG_TOPIC, default %(default)s); DLQ is <topic>-dlq")
    p.add_argument("--security-protocol", default=os.environ.get("KAFKA_SECURITY_PROTOCOL"),
                   help="PLAINTEXT | SSL | SASL_PLAINTEXT | SASL_SSL (default: client default, PLAINTEXT)")
    p.add_argument("--ca-file", help="Strimzi cluster CA cert (PEM) when using SSL")
    p.add_argument("--sasl-user")
    p.add_argument("--sasl-mechanism", default="SCRAM-SHA-512")
    args = p.parse_args()
    multi = bool(args.traffic_file or args.threat_file or args.system_file or args.config_file)
    if multi and (args.file or args.dir or args.syslog_port):
        p.error("--traffic-file/--threat-file/--system-file/--config-file can't be combined with --file/--dir/--syslog-port")
    if args.topic and args.log_type in EVENT_TYPES:
        p.error("--topic doesn't apply to system/config; use --system-topic/--config-topic")
    preset = LOG_TYPES[args.log_type]
    args.topic = args.topic or preset["topic"]
    if not (multi or args.file or args.dir or args.syslog_port):
        args.dir = preset["dir"]  # no source given: tail the log type's default directory
    if multi:
        args.log_type = "all"  # Kafka client.id only
    elif args.log_type in EVENT_TYPES:
        print(f"log-type={args.log_type} system-topic={args.system_topic} config-topic={args.config_topic}", flush=True)
    else:
        print(f"log-type={args.log_type} topic={args.topic}", flush=True)

    producer = build_producer(args)
    code = 0
    try:
        if multi:
            code = run_both(producer, args)
        elif args.file:
            run_file(producer, args)
        elif args.dir:
            run_dir(producer, args)
        else:
            run_syslog(producer, args)
    except KeyboardInterrupt:
        pass
    finally:
        left = producer.flush(10)
        if left:
            print(f"WARNING: {left} messages not delivered at shutdown", file=sys.stderr, flush=True)
    sys.exit(code)


if __name__ == "__main__":
    main()
