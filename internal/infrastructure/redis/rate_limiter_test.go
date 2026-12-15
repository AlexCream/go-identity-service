package redis

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	goredis "github.com/redis/go-redis/v9"
)

// Requiere Redis: define REDIS_ADDR (y REDIS_PASSWORD si aplica).
func newTestRateLimiter(t *testing.T) *RateLimiter {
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

	return NewRateLimiter(client)
}

func TestRateLimiterAllowsUpToLimitThenBlocks(t *testing.T) {
	ctx := context.Background()
	limiter := newTestRateLimiter(t)
	key := "ratelimit:test:" + uuid.NewString()

	for i := 1; i <= 3; i++ {
		decision, err := limiter.Allow(ctx, key, 3, time.Minute)
		if err != nil {
			t.Fatal(err)
		}

		if !decision.Allowed || decision.Remaining != 3-i {
			t.Fatalf("attempt %d: %+v", i, decision)
		}
	}

	decision, err := limiter.Allow(ctx, key, 3, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	if decision.Allowed {
		t.Fatal("fourth attempt must be blocked")
	}

	if decision.RetryAfter <= 0 || decision.RetryAfter > time.Minute {
		t.Fatalf("unexpected RetryAfter %v", decision.RetryAfter)
	}
}

func TestRateLimiterWindowExpires(t *testing.T) {
	ctx := context.Background()
	limiter := newTestRateLimiter(t)
	key := "ratelimit:test:" + uuid.NewString()

	if d, _ := limiter.Allow(ctx, key, 1, 300*time.Millisecond); !d.Allowed {
		t.Fatal("first attempt must pass")
	}

	if d, _ := limiter.Allow(ctx, key, 1, 300*time.Millisecond); d.Allowed {
		t.Fatal("second attempt must be blocked")
	}

	time.Sleep(500 * time.Millisecond)

	d, err := limiter.Allow(ctx, key, 1, 300*time.Millisecond)
	if err != nil || !d.Allowed {
		t.Fatalf("after the window expires the key must be free: %+v %v", d, err)
	}
}

func TestRateLimiterKeysAreIndependent(t *testing.T) {
	ctx := context.Background()
	limiter := newTestRateLimiter(t)

	a := "ratelimit:test:" + uuid.NewString()
	b := "ratelimit:test:" + uuid.NewString()

	limiter.Allow(ctx, a, 1, time.Minute)

	if d, _ := limiter.Allow(ctx, a, 1, time.Minute); d.Allowed {
		t.Fatal("key a must be blocked")
	}

	if d, _ := limiter.Allow(ctx, b, 1, time.Minute); !d.Allowed {
		t.Fatal("key b must not be affected")
	}
}
