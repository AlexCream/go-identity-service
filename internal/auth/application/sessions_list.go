package application

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// ActiveSession es una sesion abierta de la cuenta, tal como la ve su titular
// (COM-RF-IDE-12, DEF-063-05-09). No incluye el refresh token.
type ActiveSession struct {
	ID        uuid.UUID
	UserAgent string
	IPAddress string
	// LastUsedAt es cuando el dispositivo inicio sesion o renovo por ultima vez.
	LastUsedAt time.Time
	ExpiresAt  time.Time
	// Current indica que es la sesion del access token de la peticion.
	Current bool
}

// ListSessions devuelve las sesiones abiertas del usuario. current es la sesion del
// access token (uuid.Nil si el token no la trae).
func (s *Service) ListSessions(ctx context.Context, userID, current uuid.UUID) ([]ActiveSession, error) {
	sessions, err := s.sessions.ListActive(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}

	out := make([]ActiveSession, 0, len(sessions))

	for _, session := range sessions {
		out = append(out, ActiveSession{
			ID:         session.ID,
			UserAgent:  session.UserAgent,
			IPAddress:  session.IPAddress,
			LastUsedAt: session.CreatedAt,
			ExpiresAt:  session.ExpiresAt,
			Current:    current != uuid.Nil && session.ID == current,
		})
	}

	return out, nil
}

// CloseSession cierra una sesion del usuario: su refresh token deja de renovar. El access
// token que ya tenga ese dispositivo vale hasta que vence (15 minutos como maximo).
func (s *Service) CloseSession(ctx context.Context, userID, id uuid.UUID) error {
	deleted, err := s.sessions.DeleteActive(ctx, userID, id)
	if err != nil {
		return fmt.Errorf("close session: %w", err)
	}

	if !deleted {
		return ErrSessionNotFound
	}

	return nil
}

// CloseSessions cierra todas las sesiones del usuario salvo keep (uuid.Nil cierra todas)
// y devuelve cuantas cerro.
func (s *Service) CloseSessions(ctx context.Context, userID, keep uuid.UUID) (int, error) {
	closed, err := s.sessions.DeleteActiveExcept(ctx, userID, keep)
	if err != nil {
		return 0, fmt.Errorf("close sessions: %w", err)
	}

	return closed, nil
}
