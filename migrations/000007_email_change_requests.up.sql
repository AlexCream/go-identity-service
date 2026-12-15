-- Solicitudes de cambio de correo. users.email no cambia hasta que el usuario
-- confirma el correo nuevo con el enlace. Se conservan como auditoria.
CREATE TABLE email_change_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,

    new_email VARCHAR(254) NOT NULL,
    token_hash TEXT NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ NULL,
    cancelled_at TIMESTAMPTZ NULL,

    CONSTRAINT fk_email_change_requests_user
        FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE CASCADE,

    CONSTRAINT uq_email_change_requests_token_hash
        UNIQUE (token_hash)
);

-- Un usuario solo puede tener una solicitud pendiente.
CREATE UNIQUE INDEX uq_email_change_requests_pending_user
ON email_change_requests (user_id)
WHERE completed_at IS NULL AND cancelled_at IS NULL;
