package redis

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
	goredis "github.com/redis/go-redis/v9"
)

// Requiere Redis: define REDIS_ADDR (y REDIS_PASSWORD si aplica).
func TestRefreshSuccessorStoreRememberAndExpire(t *testing.T) {
	addr := os.Getenv("REDIS_ADDR")
	if addr == "" {
		t.Skip("REDIS_ADDR is not defined")
	}

	client := goredis.NewClient(&goredis.Options{
		Addr:     addr,
		Password: os.Getenv("REDIS_PASSWORD"),
	})
	t.Cleanup(func() { _ = client.Close() })

	ctx := context.Background()
	store := NewRefreshSuccessorStore(client)

	first, second, successor := uuid.NewString(), uuid.NewString(), uuid.NewString()

	if _, err := store.Successor(ctx, first); !errors.Is(err, application.ErrTokenNotFound) {
		t.Fatalf("expected ErrTokenNotFound, got %v", err)
	}

	if err := store.Remember(ctx, successor, time.Second, first, second); err != nil {
		t.Fatalf("remember: %v", err)
	}

	for _, previous := range []string{first, second} {
		got, err := store.Successor(ctx, previous)
		if err != nil || got != successor {
			t.Fatalf("successor of %s = %q, %v; want %q", previous, got, err, successor)
		}
	}

	time.Sleep(1100 * time.Millisecond)

	if _, err := store.Successor(ctx, first); !errors.Is(err, application.ErrTokenNotFound) {
		t.Fatalf("expected ErrTokenNotFound after ttl, got %v", err)
	}
}
