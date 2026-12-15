-- 文件名: 0006_assets.sql
-- 描述: CMDB 资产固定字段、自定义字段定义、主机自定义数据与变更历史
-- 作者: 江超欢
-- 创建日期: 2026-12-15

ALTER TABLE hosts
  ADD COLUMN idc text NOT NULL DEFAULT '',
  ADD COLUMN rack text NOT NULL DEFAULT '',
  ADD COLUMN purpose text NOT NULL DEFAULT '',
  ADD COLUMN owner text NOT NULL DEFAULT '',
  ADD COLUMN env text NOT NULL DEFAULT '',
  ADD COLUMN cpu_cores int,
  ADD COLUMN mem_mb int,
  ADD COLUMN disk_gb int,
  ADD COLUMN asset_no text NOT NULL DEFAULT '';

CREATE TABLE asset_fields (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  key text NOT NULL UNIQUE,
  label text NOT NULL DEFAULT '',
  kind text NOT NULL CHECK (kind IN ('text','number','date')),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE host_assets (
  host_id uuid PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- 资产历史不随主机删除：主机现为归档，不物理删除
CREATE TABLE asset_history (
  id bigserial PRIMARY KEY,
  host_id uuid NOT NULL REFERENCES hosts(id),
  actor_id uuid,
  changed_at timestamptz NOT NULL DEFAULT now(),
  changes jsonb NOT NULL
);
CREATE INDEX asset_history_host_idx ON asset_history (host_id, id DESC);
