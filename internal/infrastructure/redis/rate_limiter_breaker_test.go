package redis

import (
	"context"
	"errors"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

// DEF-08-02: con Redis caido, el limitador no debe hacer esperar a cada peticion. La primera
// consulta falla en un tiempo acotado y, durante la ventana del cortacircuito, las siguientes
// ni siquiera consultan Redis. No necesita Redis: usa una direccion a la que no se puede conectar.
func TestRateLimiterCircuitOpensAfterFailure(t *testing.T) {
	client := goredis.NewClient(&goredis.Options{
		Addr:        "127.0.0.1:1",
		DialTimeout: 200 * time.Millisecond,
		MaxRetries:  -1,
	})
	t.Cleanup(func() { _ = client.Close() })

	limiter := NewRateLimiter(client)
	ctx := context.Background()

	inicio := time.Now()
	if _, err := limiter.Allow(ctx, "k", 5, time.Minute); err == nil {
		t.Fatal("con Redis inalcanzable se esperaba un error")
	}

	if d := time.Since(inicio); d > queryTimeout+500*time.Millisecond {
		t.Fatalf("la primera consulta fallida tardo %v; debe acotarse a ~%v", d, queryTimeout)
	}

	// Con el circuito abierto no se consulta Redis: respuesta casi inmediata.
	inicio = time.Now()
	_, err := limiter.Allow(ctx, "k", 5, time.Minute)
	if !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("se esperaba ErrCircuitOpen, se obtuvo %v", err)
	}

	if d := time.Since(inicio); d > 50*time.Millisecond {
		t.Fatalf("con el circuito abierto la consulta tardo %v; debe ser inmediata", d)
	}

	// Pasada la ventana, una peticion prueba Redis de verdad (falla por Redis, no por el circuito).
	limiter.mu.Lock()
	limiter.openUntil = time.Now().Add(-time.Second)
	limiter.mu.Unlock()

	if _, err := limiter.Allow(ctx, "k", 5, time.Minute); err == nil || errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("la sonda debia consultar Redis y fallar por Redis, se obtuvo %v", err)
	}

	// Mientras esa sonda se reserva la ventana, el resto sigue sin consultar.
	if _, err := limiter.Allow(ctx, "k", 5, time.Minute); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("tras una sonda fallida el circuito debe seguir abierto, se obtuvo %v", err)
	}

	// Un resultado correcto cierra el circuito.
	limiter.record(nil)

	if limiter.failing || !limiter.openUntil.IsZero() {
		t.Fatal("un exito debe cerrar el circuito")
	}
}
