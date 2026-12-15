-- Roles del personal. Este servicio solo administra quien tiene cada rol; lo que
-- cada rol puede hacer sobre el contenido lo decide el servicio que lo consume.
INSERT INTO roles (name, description) VALUES
    ('ADMINISTRATOR', 'Administra usuarios, roles y toda la plataforma'),
    ('EDITOR', 'Crea y edita contenido turistico (lugares, actividades, eventos)'),
    ('PUBLISHER', 'Revisa, publica, suspende y archiva contenido y negocios'),
    ('SUPPORT', 'Atiende a usuarios y consulta informacion para soporte'),
    ('CERTIFIER', 'Otorga y revoca certificaciones en nombre de su institucion')
ON CONFLICT (name) DO NOTHING;
