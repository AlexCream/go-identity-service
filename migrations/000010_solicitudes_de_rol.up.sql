-- Solicitudes de cambio de rol (COM-RF-IDE-22 e IDE-23). Un viajero pide un rol (hoy solo
-- PROPIETARY) y el soporte o un administrador la aprueba o la rechaza. Se conservan como
-- auditoria: quien resolvio, cuando y con que motivo.
CREATE TABLE role_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,
    role_id UUID NOT NULL,

    note VARCHAR(500) NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    resolved_at TIMESTAMPTZ NULL,
    resolved_by UUID NULL,
    resolution_reason VARCHAR(500) NULL,

    CONSTRAINT fk_role_requests_user
        FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_role_requests_role
        FOREIGN KEY (role_id)
        REFERENCES roles(id)
        ON DELETE CASCADE,

    CONSTRAINT fk_role_requests_resolved_by
        FOREIGN KEY (resolved_by)
        REFERENCES users(id)
        ON DELETE SET NULL,

    -- CANCELLED la pone el sistema (por ejemplo, al dar de baja la cuenta).
    CONSTRAINT chk_role_requests_status
        CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')),

    CONSTRAINT chk_role_requests_resolved
        CHECK (
            (status = 'PENDING' AND resolved_at IS NULL)
            OR
            (status <> 'PENDING' AND resolved_at IS NOT NULL)
        )
);

-- Un usuario solo puede tener una solicitud pendiente por rol.
CREATE UNIQUE INDEX uq_role_requests_pending_user_role
ON role_requests (user_id, role_id)
WHERE status = 'PENDING';

-- Listado del personal: por estado, de la mas antigua a la mas reciente.
CREATE INDEX idx_role_requests_status_created
ON role_requests (status, created_at);
