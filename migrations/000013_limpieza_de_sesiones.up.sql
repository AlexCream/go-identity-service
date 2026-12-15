-- Limpieza programada de sesiones (refresh tokens) que ya no sirven.
--
-- Cada renovacion de token revoca la fila anterior y crea otra, asi que la tabla crece sin
-- limite si nadie la limpia. El proceso de limpieza borra las sesiones vencidas o
-- revocadas hace mas de SESSION_RETENTION (por defecto 7 dias); estos indices le evitan
-- recorrer la tabla completa. La actividad de usuarios (user_activity_days) se guarda
-- aparte, asi que borrar sesiones no altera las metricas.
CREATE INDEX idx_user_sessions_expires_at
ON user_sessions (expires_at);

CREATE INDEX idx_user_sessions_revoked_at
ON user_sessions (revoked_at)
WHERE revoked_at IS NOT NULL;
