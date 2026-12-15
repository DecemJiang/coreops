-- 文件名: 0005_tasks.sql
-- 描述: M2 批量任务与逐台目标表结构，含状态约束、账户别名与备份清单
-- 作者: 江超欢
-- 创建日期: 2026-12-15

CREATE TABLE tasks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  kind text NOT NULL CHECK (kind IN ('command','deploy','rollback','node_upgrade')),
  created_by uuid NOT NULL REFERENCES users(id),
  parent_task_id uuid REFERENCES tasks(id),
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','succeeded','failed','partial','interrupted','canceled')),
  content jsonb NOT NULL,
  strategy jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  started_at timestamptz,
  finished_at timestamptz
);

CREATE TABLE task_targets (
  task_id uuid NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  target_type text NOT NULL CHECK (target_type IN ('host','node')),
  target_id uuid NOT NULL,
  node_id uuid NOT NULL REFERENCES nodes(id),
  account_alias text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','succeeded','failed','unauthorized','skipped','interrupted')),
  exit_code int,
  stdout text NOT NULL DEFAULT '',
  stderr text NOT NULL DEFAULT '',
  output_truncated boolean NOT NULL DEFAULT false,
  duration_ms bigint NOT NULL DEFAULT 0,
  error_message text NOT NULL DEFAULT '',
  backup jsonb,
  started_at timestamptz,
  finished_at timestamptz,
  PRIMARY KEY (task_id, target_id)
);

CREATE INDEX ON task_targets (task_id, status);
