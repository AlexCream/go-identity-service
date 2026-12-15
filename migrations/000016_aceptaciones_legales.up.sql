-- Historial de aceptaciones y permisos de cada cuenta (COM-RN-59; COM-RNF-SEG-11).
--
-- Cada fila es una decision de la persona: que documento o permiso (consent_type), en
-- que version, si lo otorgo o lo retiro (granted) y cuando. Nunca se actualiza ni se
-- borra: la situacion vigente es la fila mas reciente de cada tipo. Asi queda la
-- constancia de que version acepto y en que fecha, aunque el documento cambie despues.
--
-- Tipos de hoy:
--   TERMS           Terminos y Condiciones de Uso.
--   PRIVACY_NOTICE  Aviso de privacidad.
-- Un permiso revocable futuro (por ejemplo, recibir novedades) se agrega como un tipo
-- nuevo en una migracion; granted = FALSE registra que se retiro.
--
-- La baja de la cuenta no borra el historial: queda ligado a la cuenta anonimizada como
-- constancia de lo aceptado.
CREATE TABLE user_consents (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id UUID NOT NULL,
    consent_type VARCHAR(30) NOT NULL,
    version VARCHAR(30) NOT NULL,
    granted BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_user_consents_user
        FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE CASCADE,

    CONSTRAINT chk_user_consents_type
        CHECK (consent_type IN ('TERMS', 'PRIVACY_NOTICE')),

    CONSTRAINT chk_user_consents_version
        CHECK (length(trim(version)) > 0)
);

CREATE INDEX idx_user_consents_latest
    ON user_consents (user_id, consent_type, id DESC);
