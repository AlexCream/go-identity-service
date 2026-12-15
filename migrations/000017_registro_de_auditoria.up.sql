-- Registro de auditoria de las acciones administrativas (COM-RNF-SEG-12, SEC-92;
-- DEF-038-06-03): quien hizo que, sobre quien y cuando.
--
-- Acciones de hoy (action):
--   role.assigned / role.revoked                 asignar o retirar un rol (details.role)
--   user.status_changed                          suspender, deshabilitar o reactivar (details.status)
--   account.invited / account.invitation_resent  cuentas internas (details.role)
--   role_request.approved / role_request.rejected solicitud de rol (details.request_id, role, reason)
--   account.deleted                              baja de la propia cuenta
--
-- Nunca se actualiza ni se borra. Sin llaves foraneas: la fila debe sobrevivir a la baja
-- de la cuenta (que se anonimiza) y no debe impedirla.
CREATE TABLE audit_log (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor_id UUID NULL,
    action VARCHAR(60) NOT NULL,
    target_type VARCHAR(30) NOT NULL,
    target_id UUID NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_address INET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_log_created_at ON audit_log (created_at DESC);
CREATE INDEX idx_audit_log_actor ON audit_log (actor_id, created_at DESC);
CREATE INDEX idx_audit_log_target ON audit_log (target_id, created_at DESC);
