# Colección de Bruno

Pruebas de los 31 endpoints del servicio de identidad (código de estado y cuerpo). Las que dependen de
un enlace enviado por correo (verificar correo, confirmar cambio de correo, invitaciones) necesitan que
pegues el token a mano: ver «Tokens de los correos».

## Uso

1. Instala [Bruno](https://www.usebruno.com/) y abre esta carpeta (`docs/bruno`) con
   **Open Collection**.
2. Elige el entorno **local** (arriba a la derecha): apunta a `http://localhost:50310`
   (servicio); `produccion` apunta al servidor de pruebas. Si tu servicio usa otro puerto, cámbialo en `environments/local.bru`.
3. Levanta el servicio y su infraestructura (ver el [readme](../../readme.md)).
4. Crea un administrador y define las dos variables manuales (abajo).
5. Ejecuta toda la colección con **Run**, o las peticiones una por una.

### Desde la terminal (útil para CI)

```bash
cd docs/bruno
npx @usebruno/cli run -r --env local \
  --env-var adminAccessToken=<access_token> --env-var targetUserId=<uuid>
```

## Qué cubre cada carpeta

| Carpeta | Qué prueba | Necesita |
|---|---|---|
| `system` | `/health` y el JWKS | — |
| `auth` | Registro, login, `/users/me`, renovación, cierre de sesión y verificación de correo | token del correo |
| `errors` | 18 casos que deben fallar con un código concreto (400, 401, 403, 404, 409…) | — |
| `password` | Recuperación y cambio de contraseña | — |
| `emailchange` | Solicitar, consultar, confirmar y cancelar el cambio de correo | token del correo |
| `roles` | Listar, consultar, asignar y revocar roles | administrador |
| `cuentas` | Cuenta interna por invitación, listado, suspensión y reactivación | administrador + token del correo |
| `perfil` | Editar el perfil y dar de baja la cuenta (crea su propio usuario) | — |
| `solicitudes` | Solicitud del rol de propietario: pedir, aprobar, rechazar, roles resultantes (crea su propio usuario) | administrador |

## Variables

Casi todo se encadena solo: cada petición guarda en variables lo que necesitan las
siguientes (`email`, `password`, `accessToken`, `refreshToken`, tokens de los enlaces, etc.).
**Solo dos se definen a mano**, porque dependen de tu base de datos:

| Variable | Qué poner |
|---|---|
| `adminAccessToken` | `access_token` de un usuario `ADMINISTRATOR` (la carpeta `solicitudes` también funciona con el de un `SUPPORT`) |
| `targetUserId` | `id` de cualquier usuario (lo usan las peticiones de `roles`) |

### Tokens de los correos

Las peticiones que usan un enlace recibido por correo leen su token de estas variables, que ahora se
definen **a mano** (en el entorno o con `--env-var`): `verificationToken` (verificar correo),
`emailChangeToken` (confirmar cambio de correo), `resetToken` (Reset password) e `invitationToken` (definir contraseña de una cuenta interna).
El token es el valor `token=` del enlace del correo. Con `SMTP_HOST` vacío no se envía ningún correo y el
enlace sale en el log del servicio (`docker logs turismoapp-identity`).

> **Con un SMTP real, no ejecutes la colección completa:** crea usuarios con correos ficticios y el
> proveedor intentaría entregarlos (rebotes que dañan la reputación del remitente). Para esas pruebas deja
> `SMTP_HOST` vacío.

Para obtener un administrador: registra un usuario (`auth/Signup`) y ejecuta
`docker compose run --rm identity /grantrole -email <correo> -role ADMINISTRATOR`
(ver la nota `Identidad_Despliegue` de la bóveda de Obsidian); luego inicia sesión con él y copia el `access_token`
(dura 15 minutos).

## Notas

- **Límite de peticiones:** la colección funciona con el límite activado, pero cada corrida hace
  unos 5 registros y el límite es de 20 por hora y por IP: tras unas 4 corridas seguidas verás
  `429 too_many_requests` (espera `Retry-After` segundos). Para pruebas intensivas arranca el
  servicio con `RATE_LIMIT_ENABLED=false`.
- **`Dar de baja la cuenta` es irreversible:** anonimiza el usuario de prueba de la carpeta
  `perfil`, que se crea nuevo en cada corrida.
- `Refresh token revocado` (en `errors`) depende de que `auth/Logout` se haya ejecutado antes.
- No guardes contraseñas ni tokens reales en esta colección.
