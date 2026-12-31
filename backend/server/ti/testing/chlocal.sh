#!/usr/bin/env bash
# Starts a LOCAL, THROWAWAY ClickHouse for the CSIRT-Fin tests and creates the two firewall tables with the production column names and types (reduced to the columns the module reads).
# Refuses anything but localhost. Usage:   eval "$(backend/server/ti/testing/chlocal.sh start /some/dir)"      ...      backend/server/ti/testing/chlocal.sh stop /some/dir
# `start` prints `export` lines for CH_URL / CH_USER / CH_PASSWORD (a READ-ONLY user, exactly what the API uses) and TI_TEST_CH_ADMIN_* (the seeder's writer). No real data is ever involved.
set -euo pipefail
CMD="${1:?start|stop}"; DIR="${2:?working directory}"; PORT="${TI_TEST_CH_PORT:-18299}"
case "$CMD" in
stop) [ -f "$DIR/ch.pid" ] && kill "$(cat "$DIR/ch.pid")" 2>/dev/null || true; exit 0;;
start) ;;
*) echo "usage: $0 start|stop DIR" >&2; exit 2;;
esac
mkdir -p "$DIR"
cat > "$DIR/config.xml" <<XML
<clickhouse><logger><level>warning</level><console>1</console></logger><http_port>$PORT</http_port><tcp_port>$((PORT+1000))</tcp_port><listen_host>127.0.0.1</listen_host>
<path>$DIR/data/</path><tmp_path>$DIR/tmp/</tmp_path><user_files_path>$DIR/uf/</user_files_path><timezone>Asia/Kolkata</timezone>
<user_directories><users_xml><path>$DIR/users.xml</path></users_xml><local_directory><path>$DIR/access/</path></local_directory></user_directories></clickhouse>
XML
cat > "$DIR/users.xml" <<XML
<clickhouse><profiles><default/></profiles><quotas><default/></quotas><users><admin><password>testadmin</password><networks><ip>127.0.0.1</ip></networks><profile>default</profile><quota>default</quota><access_management>1</access_management></admin></users></clickhouse>
XML
clickhouse server --config-file="$DIR/config.xml" > "$DIR/server.log" 2>&1 &
echo $! > "$DIR/ch.pid"
A() { curl -sf -u admin:testadmin "http://127.0.0.1:$PORT/" --data-binary "$1"; }
for i in $(seq 1 60); do A 'SELECT 1' >/dev/null 2>&1 && break; sleep 0.5; done
A 'DROP DATABASE IF EXISTS `network-logs`' >/dev/null; A 'CREATE DATABASE `network-logs`' >/dev/null
A 'CREATE TABLE `network-logs`.traffic_logs (event_time DateTime('"'UTC'"'), ingest_time DateTime64(3,'"'UTC'"') DEFAULT now64(3), receive_time DateTime('"'UTC'"') DEFAULT now(), start_time DateTime('"'UTC'"') DEFAULT now(), elapsed_sec UInt32, firewall_host LowCardinality(String), serial_number LowCardinality(String), device_name LowCardinality(String), vsys LowCardinality(String), log_type LowCardinality(String), log_subtype LowCardinality(String), rule_name LowCardinality(String), action LowCardinality(String), session_end_reason LowCardinality(String), src_ip String, dst_ip String, nat_src_ip String, nat_dst_ip String, src_port UInt16, dst_port UInt16, protocol LowCardinality(String), src_zone LowCardinality(String), dst_zone LowCardinality(String), session_id UInt64, sequence_number UInt64 DEFAULT 0, src_location LowCardinality(String), dst_location LowCardinality(String), bytes UInt64, bytes_sent UInt64, bytes_received UInt64, packets UInt64, application LowCardinality(String), url_category LowCardinality(String) DEFAULT '"''"') ENGINE = MergeTree PARTITION BY toYYYYMMDD(event_time) ORDER BY (toStartOfHour(event_time), src_ip, dst_ip, event_time)' >/dev/null
A 'CREATE TABLE `network-logs`.threat_logs (event_time DateTime('"'UTC'"'), ingest_time DateTime64(3,'"'UTC'"') DEFAULT now64(3), serial_number LowCardinality(String), session_id UInt64, sequence_number UInt64, src_ip String, dst_ip String, nat_dst_ip String, src_port UInt16, dst_port UInt16, protocol LowCardinality(String), application LowCardinality(String), threat_id UInt32, threat_name String, threat_category LowCardinality(String), severity LowCardinality(String), action LowCardinality(String), rule_name LowCardinality(String), log_subtype LowCardinality(String), src_zone LowCardinality(String), dst_zone LowCardinality(String), url_or_filename String, direction LowCardinality(String), firewall_host LowCardinality(String)) ENGINE = MergeTree PARTITION BY toYYYYMMDD(event_time) ORDER BY (toStartOfHour(event_time), severity, src_ip, dst_ip, event_time)' >/dev/null
A "CREATE USER ndr_api_read IDENTIFIED WITH sha256_password BY 'local-read-only'" >/dev/null
A 'GRANT SELECT ON `network-logs`.* TO ndr_api_read' >/dev/null
A 'GRANT SELECT ON system.parts TO ndr_api_read' >/dev/null
echo "export CH_URL=http://127.0.0.1:$PORT CH_USER=ndr_api_read CH_PASSWORD=local-read-only CH_DATABASE=network-logs TI_TEST_CH_ADMIN_URL=http://127.0.0.1:$PORT TI_TEST_CH_ADMIN_USER=admin TI_TEST_CH_ADMIN_PASSWORD=testadmin"
