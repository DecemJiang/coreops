-- 文件名: 0009_rbac_admin.sql
-- 描述: 用户停用标记、用户组、角色与授权主体类型/角色引用扩展
-- 作者: 江超欢
-- 创建日期: 2026-12-15

ALTER TABLE users ADD COLUMN is_active boolean NOT NULL DEFAULT true;

CREATE TABLE user_groups (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  description text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_group_members (
  group_id uuid NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (group_id, user_id)
);

CREATE TABLE roles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  description text NOT NULL DEFAULT '',
  actions text[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE grants DROP CONSTRAINT IF EXISTS grants_subject_type_check;
ALTER TABLE grants DROP CONSTRAINT IF EXISTS grants_subject_id_fkey;
ALTER TABLE grants ADD CONSTRAINT grants_subject_type_check CHECK (subject_type IN ('user','group'));
ALTER TABLE grants ADD COLUMN role_id uuid REFERENCES roles(id);
