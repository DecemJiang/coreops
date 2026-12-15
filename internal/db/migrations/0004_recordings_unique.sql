-- 文件名: 0004_recordings_unique.sql
-- 描述: 每个终端会话只保留一条录像元信息，供节点断线重传时按会话幂等覆盖
-- 作者: 江超欢
-- 创建日期: 2026-12-15

CREATE UNIQUE INDEX IF NOT EXISTS recordings_terminal_session_id_key ON recordings (terminal_session_id);
