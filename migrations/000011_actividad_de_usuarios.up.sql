-- Usuarios activos (COM-RF-MET-01) y turismo interno por residencia (COM-RF-MET-02).
--
-- Guarda los dias en que cada cuenta uso las aplicaciones con conexion: un dia cuenta si
-- inicio sesion o renovo su token, y ambas cosas abren una fila en user_sessions. Solo se
-- consulta de forma agregada; ningun endpoint devuelve filas (COM-RN-47).
--
-- El dia se calcula en la hora de Baja California Sur, la misma zona con la que el
-- servicio interpreta los periodos (application.MetricsTimeZone) y la que usa contenido.
CREATE TABLE user_activity_days (
    day DATE NOT NULL,
    user_id UUID NOT NULL,

    PRIMARY KEY (day, user_id),

    CONSTRAINT fk_user_activity_user
        FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE CASCADE
);

CREATE INDEX idx_user_activity_user ON user_activity_days (user_id);

CREATE OR REPLACE FUNCTION record_user_activity()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO user_activity_days (day, user_id)
    VALUES ((NEW.created_at AT TIME ZONE 'America/Mazatlan')::date, NEW.user_id)
    ON CONFLICT DO NOTHING;

    RETURN NULL;
END;
$$;

CREATE TRIGGER trg_user_sessions_activity
AFTER INSERT ON user_sessions
FOR EACH ROW EXECUTE FUNCTION record_user_activity();

-- Recupera la actividad de las sesiones que ya existen.
INSERT INTO user_activity_days (day, user_id)
SELECT DISTINCT (created_at AT TIME ZONE 'America/Mazatlan')::date, user_id
FROM user_sessions
ON CONFLICT DO NOTHING;

-- Las altas de un periodo se cuentan por fecha de creacion de la cuenta.
CREATE INDEX idx_users_created_at ON users (created_at);
