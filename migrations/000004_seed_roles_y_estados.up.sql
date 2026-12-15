INSERT INTO roles (name, description)
VALUES (
    'TOURIST',
    'Rol para los usuarios generales de la aplicación, turistas y visitantes'
)
ON CONFLICT (name) DO NOTHING;

INSERT INTO mexican_states (code, name) VALUES
    ('MX-AGU', 'Aguascalientes'),
    ('MX-BCN', 'Baja California'),
    ('MX-BCS', 'Baja California Sur'),
    ('MX-CAM', 'Campeche'),
    ('MX-CHP', 'Chiapas'),
    ('MX-CHH', 'Chihuahua'),
    ('MX-CMX', 'Ciudad de México'),
    ('MX-COA', 'Coahuila'),
    ('MX-COL', 'Colima'),
    ('MX-DUR', 'Durango'),
    ('MX-GUA', 'Guanajuato'),
    ('MX-GRO', 'Guerrero'),
    ('MX-HID', 'Hidalgo'),
    ('MX-JAL', 'Jalisco'),
    ('MX-MEX', 'Estado de México'),
    ('MX-MIC', 'Michoacán'),
    ('MX-MOR', 'Morelos'),
    ('MX-NAY', 'Nayarit'),
    ('MX-NLE', 'Nuevo León'),
    ('MX-OAX', 'Oaxaca'),
    ('MX-PUE', 'Puebla'),
    ('MX-QUE', 'Querétaro'),
    ('MX-ROO', 'Quintana Roo'),
    ('MX-SLP', 'San Luis Potosí'),
    ('MX-SIN', 'Sinaloa'),
    ('MX-SON', 'Sonora'),
    ('MX-TAB', 'Tabasco'),
    ('MX-TAM', 'Tamaulipas'),
    ('MX-TLA', 'Tlaxcala'),
    ('MX-VER', 'Veracruz'),
    ('MX-YUC', 'Yucatán'),
    ('MX-ZAC', 'Zacatecas')
ON CONFLICT (code) DO NOTHING;
