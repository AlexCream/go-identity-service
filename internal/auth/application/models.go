package application

import (
	"time"

	"github.com/google/uuid"
)

type GeneratedAccessToken struct {
	Value     string
	ExpiresAt time.Time
}

type AccessTokenClaims struct {
	UserID        uuid.UUID
	Roles         []string
	EmailVerified bool
	// TokenID es el "jti": el id de la sesion con la que se emitio el token.
	TokenID   string
	ExpiresAt time.Time
}

type SignUpInput struct {
	Name               string
	Username           string
	CountryCode        string
	ResidenceStateCode *string
	PreferredLanguage  *string
	Email              string
	Password           string
	// AgeDeclaration es ADULT o MINOR; MINOR exige GuardianConsent.
	AgeDeclaration  string
	GuardianConsent bool
	// AcceptLegal acepta la version vigente de los Terminos y del aviso de privacidad.
	AcceptLegal bool
}

type LoginInput struct {
	Email     string
	Password  string
	UserAgent string
}

type RefreshInput struct {
	RefreshToken string
	UserAgent    string
}

type UserResult struct {
	ID                 string
	Name               string
	Username           string
	Email              string
	CountryCode        string
	ResidenceStateCode *string
	PreferredLanguage  *string
	BirthYear          *int
	AgeDeclaration     *string
	EmailVerified      bool
	Roles              []string
	CreatedAt          time.Time
}

// TokenResult agrupa el par de tokens emitido en login y refresh.
type TokenResult struct {
	AccessToken string
	TokenType   string
	ExpiresAt   time.Time

	RefreshToken     string
	RefreshExpiresAt time.Time
}

type LoginResult struct {
	User UserResult

	TokenResult
}

// Session representa un refresh token emitido (solo se guarda su hash).
type Session struct {
	ID               uuid.UUID
	UserID           uuid.UUID
	RefreshTokenHash string
	UserAgent        string
	// IPAddress es la IP del cliente al crear la sesion; vacia si no se conoce.
	IPAddress string
	// CreatedAt es cuando se emitio el refresh token: con la rotacion, la ultima vez que
	// el dispositivo inicio sesion o renovo.
	CreatedAt time.Time
	ExpiresAt time.Time
	RevokedAt *time.Time
}

// EmailChangeRequest es una solicitud de cambio de correo pendiente.
type EmailChangeRequest struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	NewEmail  string
	TokenHash string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// EmailChangeResult describe un cambio confirmado (para avisar al correo anterior).
type EmailChangeResult struct {
	UserID   uuid.UUID
	Name     string
	OldEmail string
	NewEmail string
}

// PendingEmailChange es lo que se muestra al usuario de su solicitud vigente.
type PendingEmailChange struct {
	NewEmail  string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// AdminUser es la vista de un usuario para la administracion de cuentas.
type AdminUser struct {
	ID            uuid.UUID
	Name          string
	Username      string
	Email         string
	CountryCode   string
	Status        string
	EmailVerified bool
	Roles         []string
	CreatedAt     time.Time
	LastLoginAt   *time.Time
}

type UserFilter struct {
	Query  string
	Role   string
	Status string
	Limit  int
	Offset int
}

type UserPage struct {
	Items  []AdminUser
	Total  int
	Limit  int
	Offset int
}

type InternalAccountInput struct {
	Name               string
	Username           string
	Email              string
	Role               string
	CountryCode        string
	ResidenceStateCode *string
	PreferredLanguage  *string
}

// ProfileInput es una actualizacion parcial del perfil propio: los campos nil no se
// modifican. Un texto vacio borra el valor opcional; BirthYear 0 lo borra.
type ProfileInput struct {
	Name               *string
	Username           *string
	CountryCode        *string
	ResidenceStateCode *string
	PreferredLanguage  *string
	BirthYear          *int
	// AgeDeclaration declara la edad (ADULT o MINOR); MINOR exige GuardianConsent.
	AgeDeclaration  *string
	GuardianConsent bool
}

// ProfileUpdate son los valores finales del perfil que se guardan.
type ProfileUpdate struct {
	Name               string
	Username           string
	CountryCode        string
	ResidenceStateCode *string
	PreferredLanguage  *string
	BirthYear          *int
	AgeDeclaration     *string
	// AgeDeclarationChanged renueva la fecha de la declaracion.
	AgeDeclarationChanged bool
}

// Estados de una solicitud de cambio de rol. CANCELLED la pone el sistema (por
// ejemplo, al dar de baja la cuenta del solicitante).
const (
	RoleRequestPending   = "PENDING"
	RoleRequestApproved  = "APPROVED"
	RoleRequestRejected  = "REJECTED"
	RoleRequestCancelled = "CANCELLED"
)

var validRoleRequestStatuses = map[string]bool{
	RoleRequestPending:   true,
	RoleRequestApproved:  true,
	RoleRequestRejected:  true,
	RoleRequestCancelled: true,
}

// RoleRequest es la solicitud de un usuario para obtener un rol (hoy, PROPIETARY).
type RoleRequest struct {
	ID               uuid.UUID
	UserID           uuid.UUID
	Role             string
	Note             string
	Status           string
	CreatedAt        time.Time
	ResolvedAt       *time.Time
	ResolvedBy       *uuid.UUID
	ResolutionReason string
}

// RoleRequestInput son los datos que da el viajero al solicitar un rol. Role vacio
// equivale a PROPIETARY; Note es opcional (por ejemplo, el negocio que quiere registrar).
type RoleRequestInput struct {
	Role string
	Note string
}

// RoleRequester es quien hizo la solicitud, para que el personal la identifique.
type RoleRequester struct {
	Name          string
	Username      string
	Email         string
	EmailVerified bool
}

// StaffRoleRequest es la vista de una solicitud para el personal que la resuelve.
type StaffRoleRequest struct {
	RoleRequest

	Requester RoleRequester
}

type RoleRequestFilter struct {
	Status string
	Limit  int
	Offset int
}

type RoleRequestPage struct {
	Items  []StaffRoleRequest
	Total  int
	Limit  int
	Offset int
}
