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
func newTestStore(t *testing.T) *TokenStore {
	t.Helper()

	addr := os.Getenv("REDIS_ADDR")
	if addr == "" {
		t.Skip("REDIS_ADDR is not defined")
	}

	client := goredis.NewClient(&goredis.Options{
		Addr:     addr,
		Password: os.Getenv("REDIS_PASSWORD"),
	})

	t.Cleanup(func() { _ = client.Close() })

	if err := client.Ping(context.Background()).Err(); err != nil {
		t.Fatalf("connect to redis: %v", err)
	}

	return NewVerificationStore(client)
}

func TestVerificationStoreSaveAndConsume(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	userID := uuid.New()
	hash := uuid.NewString()

	if err := store.Save(ctx, userID, hash, time.Minute); err != nil {
		t.Fatal(err)
	}

	got, err := store.Consume(ctx, hash)
	if err != nil {
		t.Fatalf("consume failed: %v", err)
	}

	if got != userID {
		t.Fatalf("expected %s, got %s", userID, got)
	}

	// Uso unico.
	_, err = store.Consume(ctx, hash)
	if !errors.Is(err, application.ErrTokenNotFound) {
		t.Fatalf("expected ErrTokenNotFound, got %v", err)
	}
}

func TestVerificationStoreReplacesPreviousToken(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	userID := uuid.New()
	first := uuid.NewString()
	second := uuid.NewString()

	if err := store.Save(ctx, userID, first, time.Minute); err != nil {
		t.Fatal(err)
	}

	if err := store.Save(ctx, userID, second, time.Minute); err != nil {
		t.Fatal(err)
	}

	_, err := store.Consume(ctx, first)
	if !errors.Is(err, application.ErrTokenNotFound) {
		t.Fatalf("old token must be gone, got %v", err)
	}

	if _, err := store.Consume(ctx, second); err != nil {
		t.Fatalf("new token must work: %v", err)
	}
}

func TestVerificationStoreExpires(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	hash := uuid.NewString()

	if err := store.Save(ctx, uuid.New(), hash, 200*time.Millisecond); err != nil {
		t.Fatal(err)
	}

	time.Sleep(400 * time.Millisecond)

	_, err := store.Consume(ctx, hash)
	if !errors.Is(err, application.ErrTokenNotFound) {
		t.Fatalf("expired token must be gone, got %v", err)
	}
}

func TestVerificationStoreAllowSendCooldown(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	userID := uuid.New()

	allowed, err := store.AllowSend(ctx, userID, time.Minute)
	if err != nil || !allowed {
		t.Fatalf("first send = %v, %v; want true", allowed, err)
	}

	allowed, err = store.AllowSend(ctx, userID, time.Minute)
	if err != nil || allowed {
		t.Fatalf("second send = %v, %v; want false", allowed, err)
	}

	remaining, err := store.CooldownRemaining(ctx, userID)
	if err != nil || remaining <= 0 || remaining > time.Minute {
		t.Fatalf("remaining = %v, %v; want (0, 1m]", remaining, err)
	}

	remaining, err = store.CooldownRemaining(ctx, uuid.New())
	if err != nil || remaining != 0 {
		t.Fatalf("remaining without cooldown = %v, %v; want 0", remaining, err)
	}
}

// Los tokens de verificacion y de recuperacion de contrasena no se mezclan.
func TestPasswordResetAndVerificationStoresAreIsolated(t *testing.T) {
	ctx := context.Background()
	verification := newTestStore(t)
	reset := NewPasswordResetStore(verification.client)

	userID := uuid.New()
	hash := uuid.NewString()

	if err := verification.Save(ctx, userID, hash, time.Minute); err != nil {
		t.Fatal(err)
	}

	_, err := reset.Consume(ctx, hash)
	if !errors.Is(err, application.ErrTokenNotFound) {
		t.Fatalf("verification token must not work as reset token, got %v", err)
	}

	if _, err := verification.Consume(ctx, hash); err != nil {
		t.Fatalf("verification token must still be valid: %v", err)
	}

	// El cooldown tambien es independiente.
	allowed, _ := verification.AllowSend(ctx, userID, time.Minute)
	if !allowed {
		t.Fatal("verification cooldown should allow the first send")
	}

	allowed, err = reset.AllowSend(ctx, userID, time.Minute)
	if err != nil || !allowed {
		t.Fatalf("reset cooldown must be independent, got %v, %v", allowed, err)
	}
}
