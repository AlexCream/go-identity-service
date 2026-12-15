# syntax=docker/dockerfile:1

# Imagen del servicio de identidad de TurismoApp.
#
# Contiene SOLO el servicio: PostgreSQL, Redis y el servidor de correo se levantan por
# separado y el servicio los encuentra por las variables de entorno (ver .env.example).
#
#   docker build -t turismoapp-identity .
#   docker run --rm -p 127.0.0.1:50310:50310 --env-file .env turismoapp-identity
#
# Binarios incluidos en la imagen (en la raiz):
#   /api          el servicio (comando por defecto)
#   /migrate      aplica las migraciones embebidas:   docker run --rm --env-file .env <imagen> /migrate up
#   /genkey       genera la clave de firma de tokens:  docker run --rm <imagen> /genkey
#   /grantrole    asigna un rol (primer administrador)
#   /healthcheck  lo usa el HEALTHCHECK del contenedor

# ---- Compilacion ----
FROM golang:1.26-alpine AS build

WORKDIR /src

# Dependencias primero: se reutiliza la cache mientras go.mod/go.sum no cambien.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Binarios estaticos (sin CGO) para poder usar una imagen final minima.
ENV CGO_ENABLED=0 GOOS=linux
RUN go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api \
 && go build -trimpath -ldflags="-s -w" -o /out/migrate ./cmd/migrate \
 && go build -trimpath -ldflags="-s -w" -o /out/genkey ./cmd/genkey \
 && go build -trimpath -ldflags="-s -w" -o /out/grantrole ./cmd/grantrole \
 && go build -trimpath -ldflags="-s -w" -o /out/healthcheck ./cmd/healthcheck

# ---- Exportacion de binarios ----
# Solo contiene los ejecutables compilados. No es parte de la imagen: sirve para sacarlos a una
# carpeta (por ejemplo, al repositorio de infraestructura, que despliega sin codigo fuente):
#   docker build --target binaries --output type=local,dest=./salida .
# El script scripts/compilar-binarios.sh del repositorio de infraestructura lo hace por ti.
FROM scratch AS binaries
COPY --from=build /out/ /

# ---- Imagen final ----
# distroless/static: sin shell ni gestor de paquetes, con certificados CA (SMTP con TLS)
# y datos de zona horaria. Corre como usuario no root (uid 65532).
FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="turismoapp-identity" \
      org.opencontainers.image.description="Servicio de identidad de TurismoApp: cuentas, autenticacion, autorizacion y perfil" \
      org.opencontainers.image.source="https://github.com/AlexCream/go-identity-service"

COPY --from=build /out/ /

# Puerto en el que escucha el servicio dentro del contenedor. Todo TurismoApp usa el rango
# 50300-50400 (identidad: 50310); el mismo numero se publica en la maquina anfitriona.
ENV PORT=50310
EXPOSE 50310

USER nonroot:nonroot

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
  CMD ["/healthcheck"]

# CMD (y no ENTRYPOINT) para poder ejecutar otros binarios de la imagen:
#   docker run --rm --env-file .env <imagen> /migrate up
CMD ["/api"]
