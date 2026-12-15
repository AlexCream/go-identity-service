ALTER TABLE users
DROP CONSTRAINT IF EXISTS chk_users_age_declared_at,
DROP CONSTRAINT IF EXISTS chk_users_age_declaration,
DROP COLUMN IF EXISTS age_declared_at,
DROP COLUMN IF EXISTS age_declaration;
