package application

import (
	"errors"
	"time"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")

	ErrUserDisabled = errors.New("user account is disabled")

	ErrEmailAlreadyExists = errors.New("email already exists")

	ErrUsernameAlreadyExists = errors.New("username already exists")

	ErrInvalidToken = errors.New("invalid token")

	ErrInvalidInput = errors.New("invalid input")

	ErrRegistrationConflict = errors.New("registration conflict")

	ErrDefaultRoleNotFound = errors.New("default role not found")
)

var (
	ErrInvalidRefreshToken = errors.New("invalid refresh token")

	ErrUserNotFound = errors.New("user not found")

	ErrSessionNotFound = errors.New("session not found")
)

// CooldownError acompana a los errores de espera entre correos con el tiempo que
// falta; errors.Is sigue reconociendo el error base (p. ej. ErrVerificationCooldown).
type CooldownError struct {
	Err        error
	RetryAfter time.Duration
}

func (e *CooldownError) Error() string { return e.Err.Error() }

func (e *CooldownError) Unwrap() error { return e.Err }

var (
	ErrInvalidVerificationToken = errors.New("invalid verification token")

	// ErrTokenNotFound lo devuelve el almacen de tokens temporales.
	ErrTokenNotFound = errors.New("verification token not found")

	ErrEmailAlreadyVerified = errors.New("email already verified")

	ErrVerificationCooldown = errors.New("verification email was sent recently")

	ErrRoleNotFound = errors.New("role not found")

	ErrTargetUserNotFound = errors.New("target user not found")

	// ErrOwnerNotFound: la cuenta no existe o no tiene el rol PROPIETARY.
	ErrOwnerNotFound = errors.New("owner not found")

	ErrLastAdministrator = errors.New("cannot remove the last administrator")

	// ErrRoleChangeForbidden: el actor no puede asignar o quitar ese rol (el soporte
	// solo gestiona PROPIETARY; los demas roles son de los administradores).
	ErrRoleChangeForbidden = errors.New("not allowed to change this role")
)

var (
	ErrInvalidPasswordResetToken = errors.New("invalid password reset token")

	ErrInvalidCurrentPassword = errors.New("invalid current password")
)

var (
	ErrInvalidEmailChangeToken = errors.New("invalid email change token")

	ErrEmailChangeCooldown = errors.New("email change was requested recently")

	ErrNoPendingEmailChange = errors.New("no pending email change")

	// ErrEmailChangeNotFound lo devuelve el repositorio.
	ErrEmailChangeNotFound = errors.New("email change request not found")
)

var (
	ErrCannotChangeOwnStatus = errors.New("cannot change your own account status")

	ErrInvitationNotNeeded = errors.New("account already activated")

	ErrInvitationCooldown = errors.New("invitation was sent recently")
)

var (
	// ErrRoleRequestPending: el usuario ya tiene una solicitud pendiente de ese rol.
	ErrRoleRequestPending = errors.New("a role request is already pending")

	// ErrRoleRequestNotAllowed: solo un viajero (TOURIST) puede solicitar el rol.
	ErrRoleRequestNotAllowed = errors.New("account cannot request this role")

	// ErrRoleAlreadyAssigned: el usuario ya tiene el rol que solicita.
	ErrRoleAlreadyAssigned = errors.New("role is already assigned")

	ErrRoleRequestNotFound = errors.New("role request not found")

	// ErrRoleRequestResolved: la solicitud ya no esta pendiente.
	ErrRoleRequestResolved = errors.New("role request is already resolved")

	// ErrTargetUserNotActive: no se puede aprobar la solicitud de una cuenta suspendida,
	// deshabilitada o dada de baja.
	ErrTargetUserNotActive = errors.New("target user account is not active")
)
