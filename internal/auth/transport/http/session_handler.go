package httptransport

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/middleware"
	"github.com/google/uuid"
)

type sessionService interface {
	ListSessions(ctx context.Context, userID, current uuid.UUID) ([]application.ActiveSession, error)
	CloseSession(ctx context.Context, userID, id uuid.UUID) error
	CloseSessions(ctx context.Context, userID, keep uuid.UUID) (int, error)
}

type sessionResponse struct {
	ID         uuid.UUID `json:"id"`
	UserAgent  string    `json:"user_agent"`
	IPAddress  string    `json:"ip_address"`
	LastUsedAt time.Time `json:"last_used_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Current    bool      `json:"current"`
}

// SessionHandler expone las sesiones abiertas de la cuenta propia: listarlas y cerrar una
// o todas (COM-RF-IDE-12, DEF-063-05-09).
type SessionHandler struct {
	service sessionService
}

func NewSessionHandler(service sessionService) *SessionHandler {
	return &SessionHandler{service: service}
}

// RegisterRoutes registra los endpoints. requireAuth exige una sesion valida.
func (h *SessionHandler) RegisterRoutes(
	mux *http.ServeMux,
	requireAuth func(http.Handler) http.Handler,
) {
	mux.Handle("GET /api/v1/users/me/sessions", requireAuth(http.HandlerFunc(h.List)))
	mux.Handle("DELETE /api/v1/users/me/sessions/{id}", requireAuth(http.HandlerFunc(h.Close)))
	mux.Handle("DELETE /api/v1/users/me/sessions", requireAuth(http.HandlerFunc(h.CloseAll)))
}

// currentSession es la sesion del access token, o uuid.Nil si no la trae.
func currentSession(r *http.Request) uuid.UUID {
	id, _ := middleware.SessionIDFromContext(r.Context())

	return id
}

// List devuelve las sesiones abiertas, marcando la actual.
func (h *SessionHandler) List(w http.ResponseWriter, r *http.Request) {
	userID, ok := userIDOrUnauthorized(w, r)
	if !ok {
		return
	}

	sessions, err := h.service.ListSessions(r.Context(), userID, currentSession(r))
	if err != nil {
		handleAuthError(w, err)

		return
	}

	items := make([]sessionResponse, 0, len(sessions))
	for _, s := range sessions {
		items = append(items, sessionResponse{
			ID: s.ID, UserAgent: s.UserAgent, IPAddress: s.IPAddress,
			LastUsedAt: s.LastUsedAt, ExpiresAt: s.ExpiresAt, Current: s.Current,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// Close cierra una sesion. Cerrar la actual equivale a cerrar sesion en este dispositivo.
func (h *SessionHandler) Close(w http.ResponseWriter, r *http.Request) {
	userID, ok := userIDOrUnauthorized(w, r)
	if !ok {
		return
	}

	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_input", "Invalid session id")

		return
	}

	if err := h.service.CloseSession(r.Context(), userID, id); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// CloseAll cierra todas las sesiones; con keep_current=true conserva la actual.
func (h *SessionHandler) CloseAll(w http.ResponseWriter, r *http.Request) {
	userID, ok := userIDOrUnauthorized(w, r)
	if !ok {
		return
	}

	keep := uuid.Nil

	if value := r.URL.Query().Get("keep_current"); value != "" {
		keepCurrent, err := strconv.ParseBool(value)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_input", "keep_current must be true or false")

			return
		}

		if keepCurrent {
			if keep = currentSession(r); keep == uuid.Nil {
				writeError(w, http.StatusBadRequest, "current_session_unknown",
					"The access token does not identify a session; sign in again")

				return
			}
		}
	}

	closed, err := h.service.CloseSessions(r.Context(), userID, keep)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, map[string]int{"closed": closed})
}
