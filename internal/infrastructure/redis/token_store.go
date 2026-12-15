package redis

import (
	"context"
	"errors"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/google/uuid"
	goredis "github.com/redis/go-redis/v9"
)

// TokenStore guarda tokens temporales de un solo uso. Solo se almacena el hash.
// Cada proposito usa su propio prefijo, por lo que no se mezclan:
//
//	{prefix}:{hash}        -> user_id  (TTL)
//	{prefix}-user:{userID} -> hash     (TTL, invalida el token previo)
//	{prefix}-send:{userID} -> 1        (cooldown de reenvio)
type TokenStore struct {
	client *goredis.Client
	prefix string
}

var _ application.TokenStore = (*TokenStore)(nil)

// NewVerificationStore guarda los tokens de verificacion de correo.
func NewVerificationStore(client *goredis.Client) *TokenStore {
	return &TokenStore{client: client, prefix: "email-verification"}
}

// NewPasswordResetStore guarda los tokens de recuperacion de contrasena.
func NewPasswordResetStore(client *goredis.Client) *TokenStore {
	return &TokenStore{client: client, prefix: "password-reset"}
}

func (s *TokenStore) tokenKey(hash string) string {
	return s.prefix + ":" + hash
}

func (s *TokenStore) userKey(userID uuid.UUID) string {
	return s.prefix + "-user:" + userID.String()
}

func (s *TokenStore) sendKey(userID uuid.UUID) string {
	return s.prefix + "-send:" + userID.String()
}

func (s *TokenStore) Save(
	ctx context.Context,
	userID uuid.UUID,
	tokenHash string,
	ttl time.Duration,
) error {

	previous, err := s.client.Get(ctx, s.userKey(userID)).Result()
	if err != nil && !errors.Is(err, goredis.Nil) {
		return err
	}

	pipe := s.client.TxPipeline()

	if previous != "" {
		pipe.Del(ctx, s.tokenKey(previous))
	}

	pipe.Set(ctx, s.tokenKey(tokenHash), userID.String(), ttl)
	pipe.Set(ctx, s.userKey(userID), tokenHash, ttl)

	_, err = pipe.Exec(ctx)

	return err
}

func (s *TokenStore) Consume(
	ctx context.Context,
	tokenHash string,
) (uuid.UUID, error) {

	value, err := s.client.GetDel(ctx, s.tokenKey(tokenHash)).Result()
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			return uuid.Nil, application.ErrTokenNotFound
		}

		return uuid.Nil, err
	}

	userID, err := uuid.Parse(value)
	if err != nil {
		return uuid.Nil, application.ErrTokenNotFound
	}

	_ = s.client.Del(ctx, s.userKey(userID)).Err()

	return userID, nil
}

func (s *TokenStore) AllowSend(
	ctx context.Context,
	userID uuid.UUID,
	cooldown time.Duration,
) (bool, error) {

	return s.client.SetNX(ctx, s.sendKey(userID), 1, cooldown).Result()
}

// CooldownRemaining devuelve el tiempo que le queda a la espera de envio del usuario.
func (s *TokenStore) CooldownRemaining(
	ctx context.Context,
	userID uuid.UUID,
) (time.Duration, error) {
	ttl, err := s.client.PTTL(ctx, s.sendKey(userID)).Result()
	if err != nil {
		return 0, err
	}

	// PTTL devuelve valores negativos si la clave no existe o no expira.
	if ttl < 0 {
		return 0, nil
	}

	return ttl, nil
}
