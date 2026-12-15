-- Avisos pendientes para el servicio de contenido (patron outbox, COM-RF-NEG-08).
--
-- Cuando una cuenta se da de baja o pierde el rol PROPIETARY se guarda aqui un aviso, en
-- la misma transaccion que el cambio, de modo que no se pierde aunque contenido no este
-- disponible. Un proceso del servicio los envia y reintenta con espera creciente.
--
-- No hay llave foranea a users: el aviso debe enviarse aunque la cuenta ya no exista.
CREATE TABLE outbox_events (
    id BIGSERIAL PRIMARY KEY,
    event_type VARCHAR(50) NOT NULL,
    user_id UUID NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error TEXT NULL,
    delivered_at TIMESTAMPTZ NULL
);

CREATE INDEX idx_outbox_events_pending
ON outbox_events (next_attempt_at)
WHERE delivered_at IS NULL;
