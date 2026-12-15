-- 文件名: 0003_host_key.sql
-- 描述: 主机增加 SSH 主机密钥指纹字段
-- 作者: 江超欢
-- 创建日期: 2026-12-15

ALTER TABLE hosts ADD COLUMN ssh_host_key text NOT NULL DEFAULT '';
