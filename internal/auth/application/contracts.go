package application

import (
	"context"
	"time"

	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

type PasswordHasher interface {
	Hash(password string) (string, error)
	Compare(hash string, password string) error
}

type RegistrationRepository interface {
	// CreateUserWithRole crea la cuenta con su rol y, en la misma transaccion, registra
	// las aceptaciones indicadas (nil en las cuentas internas).
	CreateUserWithRole(
		ctx context.Context,
		user *user.User,
		roleName string,
		consents []Consent,
	) error
}

// ConsentRepository guarda el historial de aceptaciones y permisos (COM-RN-59).
type ConsentRepository interface {
	// Latest devuelve la decision mas reciente de cada tipo para la cuenta.
	Latest(ctx context.Context, userID uuid.UUID) ([]Consent, error)

	// Record agrega las decisiones al historial (nunca actualiza ni borra).
	Record(ctx context.Context, userID uuid.UUID, consents []Consent) error
}

type TokenManager interface {
	// emailVerified viaja en el token para que otros servicios puedan exigir un
	// correo verificado sin consultar a este (refleja el estado al emitirlo).
	// GenerateAccessToken usa sessionID como "jti": cada access token se emite junto con
	// una sesion, y asi se sabe desde que sesion llega una peticion (DEF-063-05-09).
	GenerateAccessToken(
		userID uuid.UUID,
		roles []string,
		emailVerified bool,
		sessionID uuid.UUID,
	) (*GeneratedAccessToken, error)

	ValidateAccessToken(
		token string,
	) (*AccessTokenClaims, error)
}

type SessionRepository interface {
	Create(
		ctx context.Context,
		session *Session,
	) error

	// FindByRefreshTokenHash devuelve ErrSessionNotFound si no existe.
	FindByRefreshTokenHash(
		ctx context.Context,
		hash string,
	) (*Session, error)

	// Revoke devuelve false si la sesion ya estaba revocada.
	Revoke(
		ctx context.Context,
		id uuid.UUID,
	) (bool, error)

	RevokeAllForUser(
		ctx context.Context,
		userID uuid.UUID,
	) error

	// ListActive devuelve las sesiones sin revocar ni vencer del usuario, de la mas
	// reciente a la mas antigua.
	ListActive(
		ctx context.Context,
		userID uuid.UUID,
	) ([]Session, error)

	// DeleteActive borra la sesion activa id del usuario; devuelve false si no existe,
	// es de otro usuario o ya no esta activa.
	DeleteActive(
		ctx context.Context,
		userID uuid.UUID,
		id uuid.UUID,
	) (bool, error)

	// DeleteActiveExcept borra las sesiones activas del usuario salvo keep (uuid.Nil no
	// conserva ninguna) y devuelve cuantas borro.
	DeleteActiveExcept(
		ctx context.Context,
		userID uuid.UUID,
		keep uuid.UUID,
	) (int, error)
}

// RefreshSuccessorStore guarda por poco tiempo que refresh tokens ya rotados fueron
// reemplazados por otro (margen de gracia de Refresh). Solo se almacenan hashes.
type RefreshSuccessorStore interface {
	// Remember anota successorHash como sucesor de cada previousHash durante ttl.
	Remember(
		ctx context.Context,
		successorHash string,
		ttl time.Duration,
		previousHashes ...string,
	) error

	// Successor devuelve el hash del sucesor, o ErrTokenNotFound si no hay o expiro.
	Successor(
		ctx context.Context,
		previousHash string,
	) (string, error)
}

type VerificationEmail struct {
	To        string
	Name      string
	Link      string
	ExpiresIn time.Duration
}

type PasswordResetEmail struct {
	To        string
	Name      string
	Link      string
	ExpiresIn time.Duration
}

type PasswordChangedEmail struct {
	To   string
	Name string
}

type EmailSender interface {
	SendVerificationEmail(
		ctx context.Context,
		email VerificationEmail,
	) error

	SendPasswordResetEmail(
		ctx context.Context,
		email PasswordResetEmail,
	) error

	// SendPasswordChangedEmail avisa al usuario de que su contrasena cambio.
	SendPasswordChangedEmail(
		ctx context.Context,
		email PasswordChangedEmail,
	) error

	// SendEmailChangeConfirmation va al correo NUEVO con el enlace de confirmacion.
	SendEmailChangeConfirmation(
		ctx context.Context,
		email EmailChangeConfirmationEmail,
	) error

	// SendEmailChangeRequestedNotice avisa al correo ACTUAL de la solicitud.
	SendEmailChangeRequestedNotice(
		ctx context.Context,
		email EmailChangeRequestedNotice,
	) error

	// SendEmailChangedNotice avisa al correo ANTERIOR de que el cambio se completo.
	SendEmailChangedNotice(
		ctx context.Context,
		email EmailChangedNotice,
	) error

	// SendAccountInvitation invita a una cuenta interna creada por un administrador
	// a definir su contrasena.
	SendAccountInvitation(
		ctx context.Context,
		email AccountInvitationEmail,
	) error

	// SendRoleRequestResult avisa al solicitante de si su solicitud de rol se
	// aprobo o se rechazo.
	SendRoleRequestResult(
		ctx context.Context,
		email RoleRequestResultEmail,
	) error
}

// TokenStore guarda tokens temporales de un solo uso (verificacion de correo,
// recuperacion de contrasena).
// Solo se almacena el hash del token, nunca el token en claro.
type TokenStore interface {
	// Save reemplaza cualquier token previo vigente del usuario.
	Save(
		ctx context.Context,
		userID uuid.UUID,
		tokenHash string,
		ttl time.Duration,
	) error

	// Consume devuelve el usuario del token y lo elimina (uso unico).
	// Devuelve ErrTokenNotFound si no existe o expiro.
	Consume(
		ctx context.Context,
		tokenHash string,
	) (uuid.UUID, error)

	// AllowSend devuelve false si ya se envio un correo dentro del cooldown.
	AllowSend(
		ctx context.Context,
		userID uuid.UUID,
		cooldown time.Duration,
	) (bool, error)

	// CooldownRemaining devuelve cuanto falta para poder volver a enviar un correo
	// al usuario (0 si ya no hay espera).
	CooldownRemaining(
		ctx context.Context,
		userID uuid.UUID,
	) (time.Duration, error)
}

type Role struct {
	Name        string
	Description string
}

type RoleRepository interface {
	ListRoles(ctx context.Context) ([]Role, error)

	GetUserRoles(
		ctx context.Context,
		userID uuid.UUID,
	) ([]string, error)

	// AssignRole es idempotente. Devuelve ErrRoleNotFound si el rol no existe.
	AssignRole(
		ctx context.Context,
		userID uuid.UUID,
		roleName string,
		assignedBy *uuid.UUID,
	) error

	// RevokeRole devuelve ErrRoleNotFound o ErrLastAdministrator segun el caso.
	RevokeRole(
		ctx context.Context,
		userID uuid.UUID,
		roleName string,
	) error

	UserHasAnyRole(
		ctx context.Context,
		userID uuid.UUID,
		roleNames ...string,
	) (bool, error)
}

type EmailChangeConfirmationEmail struct {
	To        string // correo nuevo
	Name      string
	Link      string
	ExpiresIn time.Duration
}

type EmailChangeRequestedNotice struct {
	To       string // correo actual
	Name     string
	NewEmail string // enmascarado
}

type EmailChangedNotice struct {
	To       string // correo anterior
	Name     string
	NewEmail string // enmascarado
}

type EmailChangeRepository interface {
	// Create cancela las solicitudes pendientes del usuario y guarda la nueva.
	Create(
		ctx context.Context,
		request *EmailChangeRequest,
	) error

	// FindPendingByUser devuelve la solicitud vigente (no completada, cancelada
	// ni vencida) o ErrEmailChangeNotFound.
	FindPendingByUser(
		ctx context.Context,
		userID uuid.UUID,
		now time.Time,
	) (*EmailChangeRequest, error)

	// Complete valida la solicitud y, en una sola transaccion, cambia el correo
	// del usuario (verificado) y la marca como completada. Devuelve
	// ErrInvalidEmailChangeToken si no existe, ya se uso, se cancelo o vencio, y
	// ErrEmailAlreadyExists si el correo nuevo ya lo tomo otra cuenta.
	Complete(
		ctx context.Context,
		tokenHash string,
		now time.Time,
	) (*EmailChangeResult, error)

	// CancelPending cancela la solicitud pendiente del usuario (idempotente).
	CancelPending(
		ctx context.Context,
		userID uuid.UUID,
	) error
}

type AccountInvitationEmail struct {
	To        string
	Name      string
	RoleLabel string
	Link      string
	ExpiresIn time.Duration
}

type RoleRequestResultEmail struct {
	To        string
	Name      string
	RoleLabel string
	Approved  bool
	Reason    string // motivo del rechazo, si lo hay
}

type RoleRequestRepository interface {
	// Create guarda una solicitud pendiente y completa CreatedAt. Devuelve
	// ErrRoleRequestPending si el usuario ya tiene una pendiente de ese rol y
	// ErrRoleNotFound si el rol no existe.
	Create(
		ctx context.Context,
		request *RoleRequest,
	) error

	// FindByID devuelve ErrRoleRequestNotFound si no existe.
	FindByID(
		ctx context.Context,
		id uuid.UUID,
	) (*RoleRequest, error)

	// ListByUser devuelve las solicitudes del usuario, la mas reciente primero.
	ListByUser(
		ctx context.Context,
		userID uuid.UUID,
	) ([]RoleRequest, error)

	// List devuelve una pagina para el personal: primero las pendientes (la mas
	// antigua arriba) y despues las resueltas (la mas reciente arriba).
	List(
		ctx context.Context,
		filter RoleRequestFilter,
	) (*RoleRequestPage, error)

	// Resolve aprueba o rechaza una solicitud pendiente. Al aprobar asigna el rol en
	// la misma transaccion. Devuelve ErrRoleRequestNotFound, ErrRoleRequestResolved o,
	// al aprobar la solicitud de una cuenta inactiva, ErrTargetUserNotActive.
	Resolve(
		ctx context.Context,
		id uuid.UUID,
		resolverID uuid.UUID,
		approve bool,
		reason string,
	) (*StaffRoleRequest, error)
}

type AdminUserRepository interface {
	List(ctx context.Context, filter UserFilter) (*UserPage, error)

	// SetStatus cambia el estado de la cuenta. Devuelve ErrTargetUserNotFound si no
	// existe y ErrLastAdministrator si desactivarla dejaria la plataforma sin
	// administradores activos.
	SetStatus(
		ctx context.Context,
		id uuid.UUID,
		status string,
	) error
}

type AccountRepository interface {
	// UpdateProfile devuelve ErrUsernameAlreadyExists o ErrInvalidInput.
	UpdateProfile(
		ctx context.Context,
		id uuid.UUID,
		update ProfileUpdate,
	) error

	// DeleteAccount da de baja la cuenta conservando el registro: anonimiza sus
	// datos personales (liberando correo y usuario), le quita los roles y cancela
	// cambios de correo pendientes. Devuelve ErrLastAdministrator si es el unico
	// administrador activo.
	DeleteAccount(ctx context.Context, id uuid.UUID) error
}
