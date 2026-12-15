-- Las cuentas sin pais vuelven al valor que tenian por defecto.
UPDATE users
SET country_code = 'MX',
    residence_state_code = 'MX-BCS'
WHERE country_code IS NULL;

ALTER TABLE users
DROP CONSTRAINT chk_users_mexican_state;

ALTER TABLE users
ADD CONSTRAINT chk_users_mexican_state
CHECK (
    (country_code = 'MX' AND residence_state_code IS NOT NULL)
    OR
    (country_code <> 'MX' AND residence_state_code IS NULL)
);

ALTER TABLE users
ALTER COLUMN country_code SET NOT NULL;
