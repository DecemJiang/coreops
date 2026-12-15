-- 文件名: 0007_node_packages.sql
-- 描述: 节点升级包元信息表，文件本体落本地磁盘，仅存 object_key 与 sha256
-- 作者: 江超欢
-- 创建日期: 2026-12-15

CREATE TABLE node_packages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  version text NOT NULL,
  arch text NOT NULL DEFAULT '',
  size_bytes bigint NOT NULL CHECK (size_bytes > 0),
  sha256 text NOT NULL,
  object_key text NOT NULL,
  uploaded_by uuid REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now()
);
