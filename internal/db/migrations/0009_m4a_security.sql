-- 文件名: 0009_m4a_security.sql
-- 描述: M4a 安全加固：危险命令规则表与审计查询索引
-- 作者: 江超欢
-- 创建日期: 2026-12-15

CREATE TABLE danger_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  pattern text NOT NULL,
  action text NOT NULL CHECK (action IN ('block', 'confirm')),
  enabled boolean NOT NULL DEFAULT true,
  description text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX ON audit_logs (action);
CREATE INDEX ON audit_logs (target_type, target_id);
