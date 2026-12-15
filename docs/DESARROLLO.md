# TurismoApp - Servicio de identidad

Servicio dedicado a **cuentas, autenticación, autorización y perfil personal** de la
plataforma TurismoApp. No maneja contenido turístico: eso vive en otros servicios que
consumen la identidad que este emite.

Se entrega como **un contenedor independiente**. PostgreSQL, Redis y el servidor de correo
se levantan por separado y el servicio los encuentra por variables de entorno.

**Puerto: 50310** (rango de TurismoApp: 50300–50400). Escucha en `127.0.0.1`; el acceso desde
internet lo da el nginx del administrador del servidor (no forma parte de este proyecto).

## Inicio rápido

```bash
# 1. Infraestructura (PostgreSQL, Redis, almacenamiento): repositorio aparte, junto a este
cd ../infra
cp .env.example .env                     # define POSTGRES_PASSWORD, REDIS_PASSWORD, S3_ACCESS_KEY y S3_SECRET_KEY
docker compose up -d && cd -

# 2. El servicio
cp .env.example .env                     # completa DATABASE_URL, REDIS_PASSWORD, CORS... (cada variable está descrita)
docker compose build
MSYS_NO_PATHCONV=1 docker run --rm turismoapp-identity:local /genkey > secrets/jwt-private.pem   # Git Bash
docker compose run --rm identity /migrate up
docker compose up -d

# 3. Comprobar
curl http://localhost:50310/health
```

> **PowerShell (Windows):** no uses `>` para generar la clave: guarda el archivo en UTF-16 y el
> servicio lo rechaza (`the private key is not valid PEM`). Usa
> `cmd /c "docker run --rm turismoapp-identity:local /genkey > secrets\jwt-private.pem"`.
> **Git Bash:** antepón `MSYS_NO_PATHCONV=1` a los comandos con rutas de contenedor (`/genkey`,
> `/migrate`, `/grantrole`) o se convierten en rutas de Windows.

> **Frontend (acuerdo del equipo):** corre siempre en `http://localhost:50320`, con puerto fijo y
> con el nombre `localhost` (no `127.0.0.1` ni una IP). Es el único origen que la API acepta por CORS
> y el que usan los enlaces de los correos. En Vite: `server: { port: 50320, strictPort: true }`.

Correo: configura `SMTP_*` en `.env` con tu proveedor. Si dejas `SMTP_HOST` vacío no se envía nada y los
enlaces de verificación quedan en el log (`docker logs turismoapp-identity`), solo para desarrollo.

> **Windows:** si Docker no puede publicar el puerto (`forbidden by its access permissions`), el
> sistema tiene reservado parte del rango 50300–50400; la solución está en la nota `Puertos_y_Red`.

## Documentación

La documentación narrativa vive en la **bóveda de Obsidian**
(`TurismoApp-Documentacion-Obsidian/TurismoApp/Servicios/`). Aquí solo quedan los archivos
que usan las herramientas.

| Dónde | Contenido |
|---|---|
| Nota `Identidad_API` | **Cómo comunicarse con la API** (frontend): primeros pasos, tokens, flujos, endpoints y errores |
| Nota `Identidad_Servicio` | Alcance del servicio y contrato para quien integre otros servicios |
| Nota `Identidad_Despliegue` | Imagen, variables, migraciones, clave de firma y producción |
| Nota `Identidad_Modulo_Auth` | Arquitectura, decisiones de seguridad y pruebas |
| Notas `Puertos_y_Red` y `Despliegue_y_Nginx` | Puertos del proyecto y configuración de nginx para el administrador |
| [docs/openapi.yaml](docs/openapi.yaml) | Especificación OpenAPI 3 (importable en Postman, Insomnia, Bruno o Swagger) |
| [docs/bruno/README.md](docs/bruno/README.md) | Colección de Bruno con pruebas de cada endpoint |
| [.env.example](.env.example) | Todas las variables de entorno, con su descripción |

## Estructura del repositorio

```
cmd/            api (el servicio), migrate, genkey, grantrole, healthcheck
internal/       auth (reglas, tokens, HTTP), infrastructure (postgres, redis, correo), middleware, user
migrations/     esquema SQL (embebido en el binario)
docs/           openapi.yaml y colección de Bruno
Dockerfile      imagen del servicio
compose.yml     levanta SOLO el contenedor del servicio
```

## Desarrollo

```bash
go build ./...
go vet ./...
go test ./...            # las pruebas de integración se omiten sin DATABASE_URL / REDIS_ADDR
```

Con Go de 32 bits en Windows, compila para amd64: `GOARCH=amd64 go test ./...`.

Para ejecutar las pruebas de integración, apunta `DATABASE_URL` a una base de pruebas **ya
migrada** (`go run ./cmd/migrate up`) y define `REDIS_ADDR` y `REDIS_PASSWORD`. Más detalle en la
nota `Identidad_Modulo_Auth` de la bóveda (sección Pruebas).

### Binarios para el despliegue

El servidor no compila ni descarga este repositorio: usa **binarios precompilados** que viajan en el
repositorio de infraestructura. Se generan con Docker desde este repositorio (debe estar con todos los
cambios commiteados):

```bash
cd ../infra
scripts/compilar-binarios.sh identidad
```

Usa la etapa `binaries` del `Dockerfile` (`docker build --target binaries --output ...`). Detalle en la nota
`Despliegue_con_Binarios` de la bóveda de Obsidian.

### Crear una migración

Agrega dos archivos en `migrations/` con el siguiente número consecutivo:
`000008_descripcion.up.sql` y `000008_descripcion.down.sql`. Se embeben solos en el binario y
se aplican con `/migrate up` (o `go run ./cmd/migrate up`). Una prueba verifica que no falte
ninguna pareja ni haya huecos en la numeración.
