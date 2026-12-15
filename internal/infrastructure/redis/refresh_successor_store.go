package redis

import (
	"context"
	"errors"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	goredis "github.com/redis/go-redis/v9"
)

// RefreshSuccessorStore guarda, durante el margen de gracia de la renovación, el sucesor
// de cada refresh token rotado. Solo se almacenan hashes:
//
//	refresh-successor:{hash previo} -> hash del sucesor  (TTL = margen de gracia)
type RefreshSuccessorStore struct {
	client *goredis.Client
}

var _ application.RefreshSuccessorStore = (*RefreshSuccessorStore)(nil)

func NewRefreshSuccessorStore(client *goredis.Client) *RefreshSuccessorStore {
	return &RefreshSuccessorStore{client: client}
}

func refreshSuccessorKey(hash string) string {
	return "refresh-successor:" + hash
}

func (s *RefreshSuccessorStore) Remember(
	ctx context.Context,
	successorHash string,
	ttl time.Duration,
	previousHashes ...string,
) error {

	pipe := s.client.TxPipeline()

	for _, previous := range previousHashes {
		pipe.Set(ctx, refreshSuccessorKey(previous), successorHash, ttl)
	}

	_, err := pipe.Exec(ctx)

	return err
}

func (s *RefreshSuccessorStore) Successor(
	ctx context.Context,
	previousHash string,
) (string, error) {

	value, err := s.client.Get(ctx, refreshSuccessorKey(previousHash)).Result()
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			return "", application.ErrTokenNotFound
		}

		return "", err
	}

	return value, nil
}
