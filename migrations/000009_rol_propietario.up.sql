-- Rol del propietario de un negocio (COM-RF-IDE-13 e IDE-21). Se obtiene a solicitud del
-- viajero y lo asigna el soporte o un administrador; este servicio solo administra quien
-- lo tiene, lo que puede hacer sobre los negocios lo decide el servicio de contenido.
INSERT INTO roles (name, description) VALUES
    ('PROPIETARY', 'Propietario de negocio: registra y administra sus propios negocios')
ON CONFLICT (name) DO NOTHING;
