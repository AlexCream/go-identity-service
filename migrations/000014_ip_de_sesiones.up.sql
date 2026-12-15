-- IP desde la que se inicio o renovo cada sesion.
--
-- Sirve para revisar una cuenta robada: desde donde se entro y si hubo accesos raros.
-- Es un dato personal, asi que solo se guarda mientras la sesion se conserva: la limpieza
-- programada borra la fila (y su IP) SESSION_RETENTION despues de vencer o revocarse.
-- Las sesiones anteriores a esta migracion quedan sin IP.
ALTER TABLE user_sessions
ADD COLUMN ip_address INET NULL;
