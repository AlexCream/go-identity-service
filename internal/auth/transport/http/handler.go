package httptransport

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/middleware"
	"github.com/AlexCream/go-identity-service/internal/requestinfo"
	"github.com/google/uuid"
)

type handlerService interface {
	SignUp(
		ctx context.Context,
		input application.SignUpInput,
	) (*application.UserResult, error)

	Login(
		ctx context.Context,
		input application.LoginInput,
	) (*application.LoginResult, error)

	Refresh(
		ctx context.Context,
		input application.RefreshInput,
	) (*application.TokenResult, error)

	Logout(
		ctx context.Context,
		refreshToken string,
	) error

	GetCurrentUser(
		ctx context.Context,
		userID uuid.UUID,
	) (*application.UserResult, error)

	VerifyEmail(
		ctx context.Context,
		token string,
	) error

	ResendVerificationEmail(
		ctx context.Context,
		userID uuid.UUID,
	) error

	ForgotPassword(
		ctx context.Context,
		email string,
	) error

	ResetPassword(
		ctx context.Context,
		token string,
		newPassword string,
	) error

	ChangePassword(
		ctx context.Context,
		userID uuid.UUID,
		currentPassword string,
		newPassword string,
		userAgent string,
	) (*application.TokenResult, error)

	RequestEmailChange(
		ctx context.Context,
		userID uuid.UUID,
		newEmail string,
		currentPassword string,
	) error

	ConfirmEmailChange(
		ctx context.Context,
		token string,
	) error

	CancelEmailChange(
		ctx context.Context,
		userID uuid.UUID,
	) error

	GetPendingEmailChange(
		ctx context.Context,
		userID uuid.UUID,
	) (*application.PendingEmailChange, error)

	UpdateProfile(
		ctx context.Context,
		userID uuid.UUID,
		input application.ProfileInput,
	) (*application.UserResult, error)

	DeleteAccount(
		ctx context.Context,
		userID uuid.UUID,
		currentPassword string,
	) error
}

type Handler struct {
	service handlerService
	limits  RateLimits
}

func NewHandler(
	service handlerService,
) *Handler {
	return &Handler{
		service: service,
	}
}

func (h *Handler) SignUp(
	w http.ResponseWriter,
	r *http.Request,
) {
	var req signUpRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			"Invalid request body",
		)

		return
	}

	result, err := h.service.SignUp(
		r.Context(),
		req.toInput(),
	)

	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(
		w,
		http.StatusCreated,
		newUserResponse(*result),
	)
}

func (h *Handler) Login(
	w http.ResponseWriter,
	r *http.Request,
) {
	var req loginRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			"Invalid request body",
		)

		return
	}

	result, err := h.service.Login(
		r.Context(),
		req.toInput(r.UserAgent()),
	)

	if err != nil {
		if errors.Is(err, application.ErrInvalidCredentials) {
			// Deja rastro de los intentos fallidos para detectar fuerza bruta desde el
			// monitoreo (COM-RNF-SEG-07). Solo la IP y el dominio del correo: el correo
			// completo es un dato personal.
			slog.WarnContext(
				r.Context(),
				"security: login failed",
				"ip", requestinfo.ClientIP(r.Context()),
				"email_domain", emailDomain(req.Email),
			)
		}

		handleAuthError(w, err)

		return
	}

	writeJSON(
		w,
		http.StatusOK,
		newLoginResponse(result),
	)
}

func writeJSON(
	w http.ResponseWriter,
	status int,
	data any,
) {
	w.Header().Set(
		"Content-Type",
		"application/json",
	)

	w.WriteHeader(status)

	_ = json.NewEncoder(w).Encode(data)
}

func writeError(
	w http.ResponseWriter,
	status int,
	code string,
	message string,
) {
	writeJSON(
		w,
		status,
		errorResponse{
			Error: errorDetail{
				Code:    code,
				Message: message,
			},
		},
	)
}

func decodeJSON(
	r *http.Request,
	dst any,
) error {
	decoder := json.NewDecoder(r.Body)

	decoder.DisallowUnknownFields()

	return decoder.Decode(dst)
}

func (h *Handler) Refresh(
	w http.ResponseWriter,
	r *http.Request,
) {
	var req refreshRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			"Invalid request body",
		)

		return
	}

	result, err := h.service.Refresh(
		r.Context(),
		application.RefreshInput{
			RefreshToken: req.RefreshToken,
			UserAgent:    r.UserAgent(),
		},
	)

	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(
		w,
		http.StatusOK,
		newTokenResponse(*result),
	)
}

func (h *Handler) Logout(
	w http.ResponseWriter,
	r *http.Request,
) {
	var req logoutRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			"Invalid request body",
		)

		return
	}

	if err := h.service.Logout(
		r.Context(),
		req.RefreshToken,
	); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) Me(
	w http.ResponseWriter,
	r *http.Request,
) {
	userID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		writeError(
			w,
			http.StatusUnauthorized,
			"unauthorized",
			"Authentication required",
		)

		return
	}

	result, err := h.service.GetCurrentUser(
		r.Context(),
		userID,
	)

	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(
		w,
		http.StatusOK,
		newUserResponse(*result),
	)
}

func (h *Handler) VerifyEmail(
	w http.ResponseWriter,
	r *http.Request,
) {
	var req verifyEmailRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			"Invalid request body",
		)

		return
	}

	if err := h.service.VerifyEmail(
		r.Context(),
		req.Token,
	); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) ResendVerificationEmail(
	w http.ResponseWriter,
	r *http.Request,
) {
	userID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		writeError(
			w,
			http.StatusUnauthorized,
			"unauthorized",
			"Authentication required",
		)

		return
	}

	if err := h.service.ResendVerificationEmail(
		r.Context(),
		userID,
	); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusAccepted)
}

// ForgotPassword siempre responde 202 si el correo tiene formato valido, exista
// o no la cuenta, para no revelar que correos estan registrados.
func (h *Handler) ForgotPassword(
	w http.ResponseWriter,
	r *http.Request,
) {
	var req forgotPasswordRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			"Invalid request body",
		)

		return
	}

	if err := h.service.ForgotPassword(
		r.Context(),
		req.Email,
	); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) ResetPassword(
	w http.ResponseWriter,
	r *http.Request,
) {
	var req resetPasswordRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			"Invalid request body",
		)

		return
	}

	if err := h.service.ResetPassword(
		r.Context(),
		req.Token,
		req.NewPassword,
	); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) ChangePassword(
	w http.ResponseWriter,
	r *http.Request,
) {
	userID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		writeError(
			w,
			http.StatusUnauthorized,
			"unauthorized",
			"Authentication required",
		)

		return
	}

	var req changePasswordRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			"Invalid request body",
		)

		return
	}

	tokens, err := h.service.ChangePassword(
		r.Context(),
		userID,
		req.CurrentPassword,
		req.NewPassword,
		r.UserAgent(),
	)

	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(
		w,
		http.StatusOK,
		newTokenResponse(*tokens),
	)
}

func userIDOrUnauthorized(
	w http.ResponseWriter,
	r *http.Request,
) (uuid.UUID, bool) {
	userID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		writeError(
			w,
			http.StatusUnauthorized,
			"unauthorized",
			"Authentication required",
		)
	}

	return userID, ok
}

func (h *Handler) RequestEmailChange(
	w http.ResponseWriter,
	r *http.Request,
) {
	userID, ok := userIDOrUnauthorized(w, r)
	if !ok {
		return
	}

	var req requestEmailChangeRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			"Invalid request body",
		)

		return
	}

	if err := h.service.RequestEmailChange(
		r.Context(),
		userID,
		req.NewEmail,
		req.CurrentPassword,
	); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusAccepted)
}

// ConfirmEmailChange no exige sesion: el enlace puede abrirse en otro dispositivo.
func (h *Handler) ConfirmEmailChange(
	w http.ResponseWriter,
	r *http.Request,
) {
	var req confirmEmailChangeRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			"Invalid request body",
		)

		return
	}

	if err := h.service.ConfirmEmailChange(
		r.Context(),
		req.Token,
	); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) GetPendingEmailChange(
	w http.ResponseWriter,
	r *http.Request,
) {
	userID, ok := userIDOrUnauthorized(w, r)
	if !ok {
		return
	}

	pending, err := h.service.GetPendingEmailChange(r.Context(), userID)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, pendingEmailChangeResponse{
		NewEmail:  pending.NewEmail,
		CreatedAt: pending.CreatedAt,
		ExpiresAt: pending.ExpiresAt,
	})
}

func (h *Handler) CancelEmailChange(
	w http.ResponseWriter,
	r *http.Request,
) {
	userID, ok := userIDOrUnauthorized(w, r)
	if !ok {
		return
	}

	if err := h.service.CancelEmailChange(r.Context(), userID); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// UpdateProfile modifica los datos de perfil permitidos del usuario autenticado.
func (h *Handler) UpdateProfile(
	w http.ResponseWriter,
	r *http.Request,
) {
	userID, ok := userIDOrUnauthorized(w, r)
	if !ok {
		return
	}

	var req updateProfileRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			"Invalid request body",
		)

		return
	}

	result, err := h.service.UpdateProfile(
		r.Context(),
		userID,
		application.ProfileInput{
			Name:               req.Name,
			Username:           req.Username,
			CountryCode:        req.CountryCode,
			ResidenceStateCode: req.ResidenceStateCode,
			PreferredLanguage:  req.PreferredLanguage,
			BirthYear:          req.BirthYear,
			AgeDeclaration:     req.AgeDeclaration,
			GuardianConsent:    req.GuardianConsent,
		},
	)
	if err != nil {
		handleAuthError(w, err)

		return
	}

	writeJSON(w, http.StatusOK, newUserResponse(*result))
}

// DeleteAccount da de baja la cuenta propia tras confirmar la contrasena.
func (h *Handler) DeleteAccount(
	w http.ResponseWriter,
	r *http.Request,
) {
	userID, ok := userIDOrUnauthorized(w, r)
	if !ok {
		return
	}

	var req deleteAccountRequest

	if err := decodeJSON(r, &req); err != nil {
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_request",
			"Invalid request body",
		)

		return
	}

	if err := h.service.DeleteAccount(
		r.Context(),
		userID,
		req.CurrentPassword,
	); err != nil {
		handleAuthError(w, err)

		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// emailDomain devuelve solo el dominio de un correo ("" si no tiene arroba).
func emailDomain(email string) string {
	if at := strings.LastIndex(email, "@"); at >= 0 {
		return strings.ToLower(strings.TrimSpace(email[at+1:]))
	}

	return ""
}
