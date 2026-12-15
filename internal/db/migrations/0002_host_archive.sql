-- 文件名: 0002_host_archive.sql
-- 描述: 主机软删除字段 archived_at
-- 作者: 江超欢
-- 创建日期: 2026-12-15

ALTER TABLE hosts ADD COLUMN archived_at timestamptz;
