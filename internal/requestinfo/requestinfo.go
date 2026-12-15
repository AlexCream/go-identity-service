// Package requestinfo lleva en el contexto datos de la peticion HTTP que necesitan las
// capas internas (por ahora la IP del cliente), sin que estas dependan de net/http.
package requestinfo

import "context"

type clientIPKey struct{}

// WithClientIP devuelve un contexto con la IP del cliente.
func WithClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, clientIPKey{}, ip)
}

// ClientIP devuelve la IP del cliente guardada en el contexto, o "" si no hay.
func ClientIP(ctx context.Context) string {
	ip, _ := ctx.Value(clientIPKey{}).(string)

	return ip
}

type actorIDKey struct{}

// WithActorID guarda en el contexto el usuario autenticado que hace la peticion (lo pone
// RequireAuth). Lo usa el registro de auditoria cuando el caso de uso no lo recibe.
func WithActorID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, actorIDKey{}, id)
}

// ActorID devuelve el usuario autenticado guardado en el contexto, o "" si no hay.
func ActorID(ctx context.Context) string {
	id, _ := ctx.Value(actorIDKey{}).(string)

	return id
}
