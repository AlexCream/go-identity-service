-- Las cuentas internas (personal) no tienen pais ni estado de residencia por defecto:
-- ambos quedan en NULL hasta que la persona los indique. El estado de Mexico sigue
-- siendo obligatorio cuando el pais es MX.
ALTER TABLE users
ALTER COLUMN country_code DROP NOT NULL;

ALTER TABLE users
DROP CONSTRAINT chk_users_mexican_state;

ALTER TABLE users
ADD CONSTRAINT chk_users_mexican_state
CHECK (
    (country_code IS NULL AND residence_state_code IS NULL)
    OR
    (country_code = 'MX' AND residence_state_code IS NOT NULL)
    OR
    (country_code <> 'MX' AND residence_state_code IS NULL)
);
