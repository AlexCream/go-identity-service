ALTER TABLE users
DROP CONSTRAINT IF EXISTS chk_users_mexican_state;

ALTER TABLE users
DROP CONSTRAINT IF EXISTS fk_users_residence_state;

ALTER TABLE users
DROP COLUMN IF EXISTS residence_state_code;

DROP TABLE IF EXISTS mexican_states;