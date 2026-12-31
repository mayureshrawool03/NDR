-- Run inside the existing `network-logs` database (USE `network-logs`;), next to traffic_logs / threat_logs.
-- Same pattern as threat, once per log type:
--   system:  system_kafka -> system_mv -> system_logs   (topic firewall-system-logs)
--   config:  config_kafka -> config_mv -> config_logs   (topic firewall-config-logs)
-- Copy broker / auth / consumer settings from:  SHOW CREATE TABLE threat_kafka;
-- If you changed --system-topic / --config-topic in the shipper, change kafka_topic_list below to match.

-- ===================================== SYSTEM =====================================
CREATE TABLE IF NOT EXISTS system_logs
(
    event_time         DateTime64(3, 'UTC'),                     -- device event time, normalised to UTC
    event_time_offset  LowCardinality(String),                   -- original UTC offset, e.g. +05:30
    event_time_source  LowCardinality(String),                   -- high_res | syslog_header | generated_time_assumed_utc | ingest_time
    shipped_at         DateTime64(3, 'UTC'),                     -- time the shipper published the record
    ingested_at        DateTime64(3, 'UTC') DEFAULT now64(3),    -- time ClickHouse inserted the row
    event_type         LowCardinality(String),                   -- SYSTEM
    device             LowCardinality(String),
    serial_number      String,
    subtype            LowCardinality(String),                   -- daemon, e.g. sslmgr
    event_id           LowCardinality(String),
    module             LowCardinality(String),
    severity           LowCardinality(String),
    description        String,
    object             String,
    vsys               LowCardinality(String),
    seqno              UInt64,                                   -- 0 = absent
    action_flags       LowCardinality(String),
    syslog_header      String,
    parse_warnings     Array(String),
    source             String,
    host               LowCardinality(String),
    kafka_topic        LowCardinality(String),
    kafka_partition    UInt32,
    kafka_offset       UInt64,
    raw_record         String CODEC(ZSTD(3)),

    INDEX idx_severity severity TYPE set(16) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(event_time)
ORDER BY (device, event_time, seqno)
-- TTL toDateTime(event_time) + INTERVAL 13 MONTH DELETE   -- optional retention
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS system_kafka
(
    timestamp          String,
    source             String,
    host               String,
    message            String,
    event_time         DateTime64(3, 'UTC'),
    event_time_offset  String,
    event_time_source  String,
    device             String,
    serial_number      String,
    event_type         String,
    subtype            String,
    event_id           String,
    module             String,
    severity           String,
    description        String,
    object             String,
    vsys               String,
    seqno              UInt64,
    action_flags       String,
    syslog_header      String,
    parse_warnings     Array(String)
)
ENGINE = Kafka
SETTINGS
    kafka_broker_list = '10.40.100.243:9094',
    kafka_topic_list = 'firewall-system-logs',
    kafka_group_name = 'clickhouse-system-logs',
    kafka_format = 'JSONEachRow',
    kafka_num_consumers = 1,
    kafka_handle_error_mode = 'stream';   -- bad messages land in _error/_raw_message instead of blocking the consumer
    -- add for SSL/SASL: security_protocol / sasl_mechanism / sasl_username / sasl_password

CREATE MATERIALIZED VIEW IF NOT EXISTS system_mv
TO system_logs AS
SELECT
    event_time, event_time_offset, event_time_source,
    parseDateTime64BestEffortOrZero(timestamp, 3, 'UTC') AS shipped_at,
    event_type, device, serial_number, subtype, event_id, module, severity, description, object, vsys,
    seqno, action_flags, syslog_header, parse_warnings, source, host,
    _topic AS kafka_topic, _partition AS kafka_partition, _offset AS kafka_offset,
    message AS raw_record
FROM system_kafka
WHERE length(_error) = 0;

-- ===================================== CONFIG =====================================
CREATE TABLE IF NOT EXISTS config_logs
(
    event_time         DateTime64(3, 'UTC'),
    event_time_offset  LowCardinality(String),
    event_time_source  LowCardinality(String),
    shipped_at         DateTime64(3, 'UTC'),
    ingested_at        DateTime64(3, 'UTC') DEFAULT now64(3),
    event_type         LowCardinality(String),                   -- CONFIG
    device             LowCardinality(String),
    config_path        String,                                   -- /config/devices/entry[...]/...
    config_object      String,                                   -- last entry[@name='...'] in the path
    record_name        String,                                   -- first CSV field (meaning unconfirmed)
    seqno              UInt64,                                   -- 0 = absent
    action_flags       LowCardinality(String),
    syslog_header      String,
    parse_warnings     Array(String),
    source             String,
    host               LowCardinality(String),
    kafka_topic        LowCardinality(String),
    kafka_partition    UInt32,
    kafka_offset       UInt64,
    raw_record         String CODEC(ZSTD(3)),

    INDEX idx_path config_path TYPE tokenbf_v1(10240, 3, 0) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(event_time)
ORDER BY (device, event_time, seqno)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS config_kafka
(
    timestamp          String,
    source             String,
    host               String,
    message            String,
    event_time         DateTime64(3, 'UTC'),
    event_time_offset  String,
    event_time_source  String,
    device             String,
    event_type         String,
    config_path        String,
    config_object      String,
    record_name        String,
    seqno              UInt64,
    action_flags       String,
    syslog_header      String,
    parse_warnings     Array(String)
)
ENGINE = Kafka
SETTINGS
    kafka_broker_list = '10.40.100.243:9094',
    kafka_topic_list = 'firewall-config-logs',
    kafka_group_name = 'clickhouse-config-logs',
    kafka_format = 'JSONEachRow',
    kafka_num_consumers = 1,
    kafka_handle_error_mode = 'stream';

CREATE MATERIALIZED VIEW IF NOT EXISTS config_mv
TO config_logs AS
SELECT
    event_time, event_time_offset, event_time_source,
    parseDateTime64BestEffortOrZero(timestamp, 3, 'UTC') AS shipped_at,
    event_type, device, config_path, config_object, record_name, seqno, action_flags, syslog_header, parse_warnings,
    source, host,
    _topic AS kafka_topic, _partition AS kafka_partition, _offset AS kafka_offset,
    message AS raw_record
FROM config_kafka
WHERE length(_error) = 0;

-- Messages ClickHouse itself can't parse (optional, per Kafka table), e.g.:
-- CREATE MATERIALIZED VIEW system_errors_mv ENGINE = MergeTree ORDER BY ts AS
-- SELECT now() AS ts, _topic AS topic, _offset AS off, _error AS error, _raw_message AS raw FROM system_kafka WHERE length(_error) > 0;
