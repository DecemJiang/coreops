-- 文件名: 0001_init.sql
-- 描述: M1 初始表结构：用户、会话、站点、节点、主机、授权、终端、录像与审计
-- 作者: 江超欢
-- 创建日期: 2026-12-11

CREATE TABLE users (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), username text NOT NULL UNIQUE,
  display_name text NOT NULL DEFAULT '', password_hash text, source text NOT NULL CHECK (source IN ('local','ldap')),
  is_platform_admin boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE sessions (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash bytea NOT NULL UNIQUE, expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE sites (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL UNIQUE, description text NOT NULL DEFAULT '');
CREATE TABLE nodes (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), site_id uuid NOT NULL REFERENCES sites(id), name text NOT NULL UNIQUE,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','online','offline','disabled')), version text NOT NULL DEFAULT '',
  enc_public_key text NOT NULL DEFAULT '', cert_fingerprint text NOT NULL DEFAULT '', last_seen_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE node_registration_tokens (token_hash bytea PRIMARY KEY, node_id uuid NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL, used_at timestamptz);
CREATE TABLE business_domains (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL UNIQUE, site_id uuid REFERENCES sites(id));
CREATE TABLE hosts (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), node_id uuid NOT NULL REFERENCES nodes(id), name text NOT NULL,
  address text NOT NULL, port int NOT NULL DEFAULT 22, os text NOT NULL DEFAULT 'linux', domain_id uuid REFERENCES business_domains(id),
  tags jsonb NOT NULL DEFAULT '{}'::jsonb, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (node_id, address, port));
CREATE TABLE host_accounts (host_id uuid NOT NULL REFERENCES hosts(id) ON DELETE CASCADE, alias text NOT NULL, username text NOT NULL,
  auth_type text NOT NULL CHECK (auth_type IN ('password','key')), credential_ciphertext bytea NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (host_id, alias));
CREATE TABLE grants (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), subject_type text NOT NULL DEFAULT 'user' CHECK (subject_type IN ('user')),
  subject_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE, actions text[] NOT NULL,
  scope_type text NOT NULL CHECK (scope_type IN ('global','domain','host','tag')), scope_ids uuid[] NOT NULL DEFAULT '{}',
  scope_tags jsonb NOT NULL DEFAULT '{}'::jsonb, account_alias text NOT NULL DEFAULT '',
  effect text NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow','deny')), conditions jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE terminal_sessions (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL REFERENCES users(id),
  host_id uuid NOT NULL REFERENCES hosts(id), node_id uuid NOT NULL REFERENCES nodes(id), account_alias text NOT NULL,
  cols int NOT NULL, rows int NOT NULL, started_at timestamptz NOT NULL DEFAULT now(), ended_at timestamptz,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','closed','error')));
CREATE TABLE recordings (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), terminal_session_id uuid NOT NULL REFERENCES terminal_sessions(id) ON DELETE CASCADE,
  object_key text NOT NULL UNIQUE, size_bytes bigint NOT NULL DEFAULT 0, duration_ms bigint NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE audit_logs (id bigserial PRIMARY KEY, ts timestamptz NOT NULL DEFAULT now(), actor_id uuid, action text NOT NULL,
  target_type text NOT NULL DEFAULT '', target_id text NOT NULL DEFAULT '', detail jsonb NOT NULL DEFAULT '{}'::jsonb,
  prev_hash bytea NOT NULL, hash bytea NOT NULL);
CREATE INDEX ON audit_logs (ts);
CREATE INDEX ON audit_logs (actor_id);
