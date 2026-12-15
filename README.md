# go-identity-service

Identity and access service in Go: accounts, sessions, signed tokens and roles for a multi-service platform. It issues tokens that the other services verify on their own, without sharing secrets.

Part of a three-service backend I designed and built as project lead: **go-identity-service** (this one), [go-content-service](https://github.com/AlexCream/go-content-service) and [go-monitoring-service](https://github.com/AlexCream/go-monitoring-service). The platform runs in production.

## Features
- Registration, login, refresh-token rotation with reuse detection, logout and session cleanup
- Email verification, password reset and email change, with HTML email templates
- **JWT signed with Ed25519**, public keys exposed at `/.well-known/jwks.json` so other services verify tokens locally
- Role-based access control, internal accounts by invitation, role requests (business owner) and account suspension
- **Transactional outbox:** when an account is suspended or loses a role, an event is stored in the same transaction and delivered to the content service with retries and backoff
- Rate limiting with Redis, legal consents and an audit log
- Health and detailed health endpoints

## Tech stack
Go 1.26 (net/http standard library) · PostgreSQL (pgx) · Redis · golang-migrate · JWT/JWKS · Docker · OpenAPI · Bruno

## Numbers
- 34 API paths documented in OpenAPI
- 17 database migrations
- 59 test files, about 25k lines of Go

## Project structure
```
cmd/            API server, migration and key-generation commands
internal/
  auth/         authentication: application, security (keys, hashing), HTTP transport
  user/         accounts, roles and administration
  outbox/       transactional outbox and delivery worker
  middleware/   auth, CORS, rate limiting, request info
  infrastructure/ postgres, redis, email, migrations
migrations/     SQL migrations
docs/           openapi.yaml, Bruno collection, development guide (Spanish)
```

## Running locally
```bash
cp .env.example .env            # fill DATABASE_URL, REDIS_ADDR, SMTP_*
docker build -t identity:local .
docker run --rm identity:local /genkey > secrets/jwt-private.pem
docker compose up -d
curl http://localhost:50310/health
```
PostgreSQL and Redis are expected to be running (for example with Docker). More detail in [docs/DESARROLLO.md](docs/DESARROLLO.md).

## API
- Contract: [docs/openapi.yaml](docs/openapi.yaml)
- Request collection: [docs/bruno](docs/bruno)

## Notes
This repository is a cleaned copy of production code: no history, no credentials, and project-specific names replaced with generic ones (`TurismoApp`, `example.com`).
