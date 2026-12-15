-- 文件名: 0008_monitor.sql
-- 描述: 监控聚合表结构：监控源、Zabbix 主机映射、指标快照与告警
-- 作者: 江超欢
-- 创建日期: 2026-12-15

CREATE TABLE monitor_sources (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  api_url text NOT NULL,
  web_url text NOT NULL DEFAULT '',
  token_ciphertext bytea NOT NULL,
  sync_interval_seconds int NOT NULL DEFAULT 60 CHECK (sync_interval_seconds BETWEEN 15 AND 3600),
  metric_keys jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  last_attempt_at timestamptz,
  last_success_at timestamptz,
  last_error text NOT NULL DEFAULT '',
  next_sync_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE monitor_hosts (
  source_id uuid NOT NULL REFERENCES monitor_sources(id) ON DELETE CASCADE,
  zabbix_hostid text NOT NULL,
  name text NOT NULL DEFAULT '',
  technical_name text NOT NULL DEFAULT '',
  ip text NOT NULL DEFAULT '',
  monitored boolean NOT NULL DEFAULT true,
  mapping text NOT NULL DEFAULT 'auto' CHECK (mapping IN ('auto', 'manual')),
  host_id uuid REFERENCES hosts(id) ON DELETE SET NULL,
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (source_id, zabbix_hostid)
);

CREATE TABLE monitor_metrics (
  source_id uuid NOT NULL,
  zabbix_hostid text NOT NULL,
  metric text NOT NULL CHECK (metric IN ('cpu', 'memory', 'disk', 'uptime')),
  value text NOT NULL,
  units text NOT NULL DEFAULT '',
  clock timestamptz,
  PRIMARY KEY (source_id, zabbix_hostid, metric),
  FOREIGN KEY (source_id, zabbix_hostid) REFERENCES monitor_hosts(source_id, zabbix_hostid) ON DELETE CASCADE
);

CREATE TABLE monitor_problems (
  source_id uuid NOT NULL REFERENCES monitor_sources(id) ON DELETE CASCADE,
  eventid text NOT NULL,
  triggerid text NOT NULL DEFAULT '',
  name text NOT NULL,
  severity smallint NOT NULL CHECK (severity BETWEEN 0 AND 5),
  status text NOT NULL CHECK (status IN ('problem', 'resolved')),
  started_at timestamptz NOT NULL,
  resolved_at timestamptz,
  acknowledged boolean NOT NULL DEFAULT false,
  PRIMARY KEY (source_id, eventid)
);

CREATE TABLE monitor_problem_hosts (
  source_id uuid NOT NULL,
  eventid text NOT NULL,
  zabbix_hostid text NOT NULL,
  PRIMARY KEY (source_id, eventid, zabbix_hostid),
  FOREIGN KEY (source_id, eventid) REFERENCES monitor_problems(source_id, eventid) ON DELETE CASCADE
);

CREATE INDEX monitor_hosts_host_id_idx ON monitor_hosts (host_id);
CREATE INDEX monitor_hosts_source_host_idx ON monitor_hosts (source_id, host_id);
CREATE INDEX monitor_problem_hosts_source_zhost_idx ON monitor_problem_hosts (source_id, zabbix_hostid);
CREATE INDEX monitor_problems_status_severity_idx ON monitor_problems (status, severity);
CREATE INDEX monitor_problems_resolved_at_idx ON monitor_problems (resolved_at);
