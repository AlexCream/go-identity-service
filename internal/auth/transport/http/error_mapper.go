package httptransport

import (
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
)

// setRetryAfter agrega Retry-After (segundos, minimo 1) cuando el error trae la
// espera restante, igual que el limitador de peticiones.
func setRetryAfter(w http.ResponseWriter, err error) {
	var cooldown *application.CooldownError
	if !errors.As(err, &cooldown) {
		return
	}

	seconds := int(math.Ceil(cooldown.RetryAfter.Seconds()))
	if seconds < 1 {
		seconds = 1
	}

	w.Header().Set("Retry-After", strconv.Itoa(seconds))
}

func handleAuthError(
	w http.ResponseWriter,
	err error,
) {
	switch {

	case errors.Is(err, application.ErrInvalidInput):
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_input",
			invalidInputMessage(err),
		)

	case errors.Is(err, application.ErrEmailAlreadyExists):
		writeError(
			w,
			http.StatusConflict,
			"email_already_exists",
			"Email is already registered",
		)

	case errors.Is(err, application.ErrUsernameAlreadyExists):
		writeError(
			w,
			http.StatusConflict,
			"username_already_exists",
			"Username is already registered",
		)

	case errors.Is(err, application.ErrInvalidCredentials):
		writeError(
			w,
			http.StatusUnauthorized,
			"invalid_credentials",
			"Invalid email or password",
		)

	case errors.Is(err, application.ErrInvalidRefreshToken):
		writeError(
			w,
			http.StatusUnauthorized,
			"invalid_refresh_token",
			"Invalid or expired refresh token",
		)

	case errors.Is(err, application.ErrSessionNotFound):
		writeError(
			w,
			http.StatusNotFound,
			"session_not_found",
			"Session not found or already closed",
		)

	case errors.Is(err, application.ErrUserNotFound),
		errors.Is(err, application.ErrInvalidToken):
		writeError(
			w,
			http.StatusUnauthorized,
			"invalid_token",
			"Invalid or expired access token",
		)

	case errors.Is(err, application.ErrInvalidVerificationToken):
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_verification_token",
			"Invalid or expired verification token",
		)

	case errors.Is(err, application.ErrEmailAlreadyVerified):
		writeError(
			w,
			http.StatusConflict,
			"email_already_verified",
			"Email is already verified",
		)

	case errors.Is(err, application.ErrVerificationCooldown):
		setRetryAfter(w, err)
		writeError(
			w,
			http.StatusTooManyRequests,
			"verification_email_recently_sent",
			"A verification email was sent recently, try again later",
		)

	case errors.Is(err, application.ErrRoleNotFound):
		writeError(
			w,
			http.StatusNotFound,
			"role_not_found",
			"Role not found",
		)

	case errors.Is(err, application.ErrTargetUserNotFound):
		writeError(
			w,
			http.StatusNotFound,
			"user_not_found",
			"User not found",
		)

	case errors.Is(err, application.ErrOwnerNotFound):
		writeError(
			w,
			http.StatusNotFound,
			"owner_not_found",
			"Owner not found",
		)

	case errors.Is(err, application.ErrLastAdministrator):
		writeError(
			w,
			http.StatusConflict,
			"last_administrator",
			"Cannot remove the last administrator",
		)

	case errors.Is(err, application.ErrRoleRequestPending):
		writeError(
			w,
			http.StatusConflict,
			"role_request_pending",
			"You already have a pending request for this role",
		)

	case errors.Is(err, application.ErrRoleAlreadyAssigned):
		writeError(
			w,
			http.StatusConflict,
			"role_already_assigned",
			"You already have this role",
		)

	case errors.Is(err, application.ErrRoleRequestNotAllowed):
		writeError(
			w,
			http.StatusForbidden,
			"role_request_not_allowed",
			"Only travelers can request this role",
		)

	case errors.Is(err, application.ErrRoleRequestNotFound):
		writeError(
			w,
			http.StatusNotFound,
			"role_request_not_found",
			"Role request not found",
		)

	case errors.Is(err, application.ErrRoleRequestResolved):
		writeError(
			w,
			http.StatusConflict,
			"role_request_already_resolved",
			"The role request has already been resolved",
		)

	case errors.Is(err, application.ErrTargetUserNotActive):
		writeError(
			w,
			http.StatusConflict,
			"target_user_not_active",
			"The requester account is not active",
		)

	case errors.Is(err, application.ErrRoleChangeForbidden):
		writeError(
			w,
			http.StatusForbidden,
			"forbidden",
			"You are not allowed to assign or revoke this role",
		)

	case errors.Is(err, application.ErrInvalidPasswordResetToken):
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_password_reset_token",
			"Invalid or expired password reset token",
		)

	case errors.Is(err, application.ErrInvalidCurrentPassword):
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_current_password",
			"Current password is incorrect",
		)

	case errors.Is(err, application.ErrInvalidEmailChangeToken):
		writeError(
			w,
			http.StatusBadRequest,
			"invalid_email_change_token",
			"Invalid or expired email change token",
		)

	case errors.Is(err, application.ErrEmailChangeCooldown):
		setRetryAfter(w, err)
		writeError(
			w,
			http.StatusTooManyRequests,
			"email_change_recently_requested",
			"An email change was requested recently, try again later",
		)

	case errors.Is(err, application.ErrNoPendingEmailChange):
		writeError(
			w,
			http.StatusNotFound,
			"no_pending_email_change",
			"There is no pending email change",
		)

	case errors.Is(err, application.ErrCannotChangeOwnStatus):
		writeError(
			w,
			http.StatusConflict,
			"cannot_change_own_status",
			"You cannot change the status of your own account",
		)

	case errors.Is(err, application.ErrInvitationNotNeeded):
		writeError(
			w,
			http.StatusConflict,
			"invitation_not_needed",
			"The account has already been activated",
		)

	case errors.Is(err, application.ErrInvitationCooldown):
		writeError(
			w,
			http.StatusTooManyRequests,
			"invitation_recently_sent",
			"An invitation was sent recently, try again later",
		)

	case errors.Is(err, application.ErrUserDisabled):
		writeError(
			w,
			http.StatusForbidden,
			"user_disabled",
			"User account is disabled",
		)

	default:
		// Un error no previsto: se registra la causa para poder diagnosticarlo; al
		// cliente solo le llega el mensaje generico.
		slog.Error("error interno no controlado", "error", err)

		writeError(
			w,
			http.StatusInternalServerError,
			"internal_error",
			"Internal server error",
		)
	}
}

// invalidInputMessage devuelve el detalle de validacion del servicio
// (por ejemplo "password too short"). Son mensajes propios, seguros de exponer.
func invalidInputMessage(err error) string {
	prefix := application.ErrInvalidInput.Error() + ": "

	if detail, found := strings.CutPrefix(err.Error(), prefix); found {
		return "Invalid input: " + detail
	}

	return "Invalid input"
}
