-- Declaracion de edad de cada cuenta (COM-RNF-SEG-11; Terminos y Condiciones, art. 7).
--
-- No se verifica la edad: se guarda lo que la persona declara y cuando lo declaro, como
-- constancia ante una infraccion.
--   ADULT: declara tener 18 anos o mas.
--   MINOR: declara tener de 13 a 17 anos y contar con el consentimiento de su madre,
--          padre o tutor. Los menores de 13 no pueden registrarse.
-- La edad no limita los roles: un menor tambien puede ser propietario de un negocio.
-- Las cuentas anteriores a esta migracion y las internas quedan sin declaracion (NULL)
-- hasta que la hagan desde su perfil. La baja de la cuenta no borra la declaracion: no
-- identifica a nadie y es la constancia de lo que se declaro.
ALTER TABLE users
ADD COLUMN age_declaration VARCHAR(10) NULL,
ADD COLUMN age_declared_at TIMESTAMPTZ NULL,
ADD CONSTRAINT chk_users_age_declaration
    CHECK (age_declaration IN ('ADULT', 'MINOR')),
ADD CONSTRAINT chk_users_age_declared_at
    CHECK ((age_declaration IS NULL) = (age_declared_at IS NULL));
