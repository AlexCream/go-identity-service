package application

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/AlexCream/go-identity-service/internal/requestinfo"
	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

func generateOpaqueToken() (token string, hash string, err error) {
	raw := make([]byte, 32)

	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf(
			"generate refresh token: %w",
			err,
		)
	}

	token = base64.RawURLEncoding.EncodeToString(raw)

	return token, hashOpaqueToken(token), nil
}

func hashOpaqueToken(token string) string {
	sum := sha256.Sum256([]byte(token))

	return hex.EncodeToString(sum[:])
}

// issueTokens emite un access token (con los roles del usuario y si su correo esta
// verificado) y crea la sesión del refresh token.
func (s *Service) issueTokens(
	ctx context.Context,
	userID uuid.UUID,
	roles []string,
	emailVerified bool,
	userAgent string,
) (*TokenResult, error) {

	sessionID := uuid.New()

	access, err := s.tokenManager.GenerateAccessToken(userID, roles, emailVerified, sessionID)
	if err != nil {
		return nil, fmt.Errorf(
			"generate access token: %w",
			err,
		)
	}

	refreshToken, refreshHash, err := generateOpaqueToken()
	if err != nil {
		return nil, err
	}

	refreshExpiresAt := time.Now().Add(s.config.RefreshTokenTTL)

	if len(userAgent) > 512 {
		userAgent = userAgent[:512]
	}

	err = s.sessions.Create(ctx, &Session{
		ID:               sessionID,
		UserID:           userID,
		RefreshTokenHash: refreshHash,
		UserAgent:        userAgent,
		IPAddress:        requestinfo.ClientIP(ctx),
		ExpiresAt:        refreshExpiresAt,
	})
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}

	return &TokenResult{
		AccessToken: access.Value,
		TokenType:   "Bearer",
		ExpiresAt:   access.ExpiresAt,

		RefreshToken:     refreshToken,
		RefreshExpiresAt: refreshExpiresAt,
	}, nil
}

// Refresh rota el refresh token: el anterior se revoca y se emite un par nuevo.
// Reutilizar un token ya revocado revoca todas las sesiones del usuario, salvo dentro
// del margen de gracia (ver refreshWithinGrace).
func (s *Service) Refresh(
	ctx context.Context,
	input RefreshInput,
) (*TokenResult, error) {

	token := strings.TrimSpace(input.RefreshToken)
	if token == "" {
		return nil, fmt.Errorf(
			"%w: refresh token is required",
			ErrInvalidInput,
		)
	}

	hash := hashOpaqueToken(token)

	session, err := s.sessions.FindByRefreshTokenHash(ctx, hash)
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return nil, ErrInvalidRefreshToken
		}

		return nil, fmt.Errorf("find session: %w", err)
	}

	if session.RevokedAt != nil {
		result, handled, err := s.refreshWithinGrace(
			ctx,
			session,
			hash,
			input.UserAgent,
		)
		if handled {
			return result, err
		}

		if err := s.sessions.RevokeAllForUser(
			ctx,
			session.UserID,
		); err != nil {
			return nil, fmt.Errorf(
				"revoke user sessions: %w",
				err,
			)
		}

		return nil, ErrInvalidRefreshToken
	}

	return s.rotateSession(ctx, session, input.UserAgent, hash)
}

// refreshWithinGrace atiende un refresh token ya rotado que llega dentro del margen de
// gracia (RefreshReuseGrace). Ocurre cuando el servidor rotó el token pero el cliente
// nunca recibió o guardó el nuevo (recargó la página o se cortó la red durante la
// renovación): sin el margen, ese reintento se tomaba como robo y cerraba todas las
// sesiones de la cuenta.
//
// Solo se acepta si el sucesor del token sigue sin usarse y el reintento llega del mismo
// navegador e IP que crearon el sucesor: entonces se rota el sucesor
// (queda revocado, porque el cliente lo perdió) y se entrega un par nuevo. Si el
// sucesor ya se usó, se cerró con logout o se revocó, handled es false y Refresh aplica
// la deteccion de reutilizacion de siempre.
func (s *Service) refreshWithinGrace(
	ctx context.Context,
	session *Session,
	hash string,
	userAgent string,
) (result *TokenResult, handled bool, err error) {

	grace := s.config.RefreshReuseGrace
	if s.refreshSuccessors == nil || grace <= 0 ||
		time.Since(*session.RevokedAt) > grace {
		return nil, false, nil
	}

	successorHash, err := s.refreshSuccessors.Successor(ctx, hash)
	if err != nil {
		if errors.Is(err, ErrTokenNotFound) {
			return nil, false, nil
		}

		// Sin poder consultar el sucesor no se decide: un error temporal de Redis no
		// debe cerrar todas las sesiones del usuario.
		return nil, true, fmt.Errorf("find refresh successor: %w", err)
	}

	successor, err := s.sessions.FindByRefreshTokenHash(ctx, successorHash)
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return nil, false, nil
		}

		return nil, true, fmt.Errorf("find successor session: %w", err)
	}

	if successor.RevokedAt != nil || successor.UserID != session.UserID {
		return nil, false, nil
	}

	// El reintento legitimo viene del mismo dispositivo que hizo la rotacion, que es el
	// que creo la sesion sucesora. Desde otro navegador u otra IP no es una respuesta
	// perdida sino un token copiado: se trata como reutilizacion (DEF-028-05-01).
	if !sameClient(successor, userAgent, requestinfo.ClientIP(ctx)) {
		slog.WarnContext(ctx, "security: refresh token reused from another client",
			"user_id", session.UserID.String())

		return nil, false, nil
	}

	// El token original sigue apuntando al par vigente, por si el cliente vuelve a
	// perder la respuesta dentro del margen.
	result, err = s.rotateSession(ctx, successor, userAgent, successorHash, hash)

	return result, true, err
}

// sameClient indica si la peticion viene del mismo navegador (user agent, truncado como
// al guardarlo) y la misma IP con que se creo la sesion.
func sameClient(session *Session, userAgent, ip string) bool {
	if len(userAgent) > 512 {
		userAgent = userAgent[:512]
	}

	return session.UserAgent == userAgent && session.IPAddress == ip
}

// rotateSession revoca la sesión y emite un par nuevo. Anota el nuevo refresh token
// como sucesor de los hashes indicados para el margen de gracia.
func (s *Service) rotateSession(
	ctx context.Context,
	session *Session,
	userAgent string,
	previousHashes ...string,
) (*TokenResult, error) {

	if !session.ExpiresAt.After(time.Now()) {
		return nil, ErrInvalidRefreshToken
	}

	u, err := s.users.FindByID(ctx, session.UserID)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return nil, ErrInvalidRefreshToken
		}

		return nil, fmt.Errorf("find user: %w", err)
	}

	if u.Status != "ACTIVE" {
		return nil, ErrUserDisabled
	}

	revoked, err := s.sessions.Revoke(ctx, session.ID)
	if err != nil {
		return nil, fmt.Errorf("revoke session: %w", err)
	}

	// Otra petición concurrente ya consumió este token.
	if !revoked {
		return nil, ErrInvalidRefreshToken
	}

	roles, err := s.roles.GetUserRoles(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("get user roles: %w", err)
	}

	result, err := s.issueTokens(ctx, u.ID, roles, u.EmailVerifiedAt != nil, userAgent)
	if err != nil {
		return nil, err
	}

	s.rememberSuccessor(ctx, result.RefreshToken, previousHashes)

	return result, nil
}

// rememberSuccessor guarda, durante el margen de gracia, que los refresh tokens previos
// fueron reemplazados por el nuevo. Si falla no se interrumpe la renovación: el token
// nuevo ya se emitió y perderlo es justo lo que el margen intenta evitar.
func (s *Service) rememberSuccessor(
	ctx context.Context,
	refreshToken string,
	previousHashes []string,
) {

	grace := s.config.RefreshReuseGrace
	if s.refreshSuccessors == nil || grace <= 0 || len(previousHashes) == 0 {
		return
	}

	if err := s.refreshSuccessors.Remember(
		ctx,
		hashOpaqueToken(refreshToken),
		grace,
		previousHashes...,
	); err != nil {
		slog.Error("no se pudo guardar el sucesor del refresh token", "error", err)
	}
}

// Logout revoca la sesión del refresh token. Es idempotente.
func (s *Service) Logout(
	ctx context.Context,
	refreshToken string,
) error {

	refreshToken = strings.TrimSpace(refreshToken)
	if refreshToken == "" {
		return fmt.Errorf(
			"%w: refresh token is required",
			ErrInvalidInput,
		)
	}

	session, err := s.sessions.FindByRefreshTokenHash(
		ctx,
		hashOpaqueToken(refreshToken),
	)
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return nil
		}

		return fmt.Errorf("find session: %w", err)
	}

	if _, err := s.sessions.Revoke(ctx, session.ID); err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}

	return nil
}

// GetCurrentUser devuelve el usuario autenticado por el access token.
func (s *Service) GetCurrentUser(
	ctx context.Context,
	userID uuid.UUID,
) (*UserResult, error) {

	u, err := s.users.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return nil, ErrUserNotFound
		}

		return nil, fmt.Errorf("find user: %w", err)
	}

	if u.Status != "ACTIVE" {
		return nil, ErrUserDisabled
	}

	roles, err := s.roles.GetUserRoles(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("get user roles: %w", err)
	}

	result := newUserResult(u, roles)

	return &result, nil
}
