CREATE TABLE mexican_states (
    code VARCHAR(6) PRIMARY KEY,
    name VARCHAR(100) UNIQUE NOT NULL
);

ALTER TABLE users
ADD COLUMN residence_state_code VARCHAR(6) NULL;

ALTER TABLE users
ADD CONSTRAINT fk_users_residence_state
FOREIGN KEY (residence_state_code)
REFERENCES mexican_states(code);

ALTER TABLE users
ADD CONSTRAINT chk_users_mexican_state
CHECK (
    (country_code = 'MX' AND residence_state_code IS NOT NULL)
    OR
    (country_code <> 'MX' AND residence_state_code IS NULL)
);