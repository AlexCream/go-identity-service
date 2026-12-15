package application

import (
	"sync"
	"time"

	"github.com/AlexCream/go-identity-service/internal/user"
)

const (
	DefaultUserRole = "TOURIST"

	AdministratorRole = "ADMINISTRATOR"

	SupportRole = "SUPPORT"

	PublisherRole = "PUBLISHER"

	// EditorRole identifica a los editores del panel de contenido (CU-51).
	EditorRole = "EDITOR"

	// PropietaryRole identifica a los propietarios de negocio. Lo asignan el soporte o
	// un administrador a solicitud del viajero (COM-RF-IDE-21 a IDE-23).
	PropietaryRole = "PROPIETARY"
)

// Dependencies son las implementaciones que el servicio necesita.
type Dependencies struct {
	Users          user.Repository
	Registration   RegistrationRepository
	Sessions       SessionRepository
	Roles          RoleRepository
	Verifications  TokenStore
	PasswordResets TokenStore
	EmailChanges   EmailChangeRepository
	AdminUsers     AdminUserRepository
	Accounts       AccountRepository
	RoleRequests   RoleRequestRepository
	Consents       ConsentRepository
	Mailer         EmailSender
	PasswordHasher PasswordHasher
	TokenManager   TokenManager

	// RefreshSuccessors guarda el sucesor de cada refresh token rotado durante
	// Config.RefreshReuseGrace. Opcional: con nil no hay margen de gracia.
	RefreshSuccessors RefreshSuccessorStore

	// Audit guarda el registro de auditoria de las acciones administrativas
	// (COM-RNF-SEG-12). Opcional: con nil no se registran.
	Audit AuditRepository
}

type Config struct {
	RefreshTokenTTL time.Duration

	// RefreshReuseGrace es el margen en que un refresh token recien rotado se acepta
	// otra vez sin tomarse como robo, si su sucesor aun no se uso. 0 lo desactiva.
	RefreshReuseGrace time.Duration

	// EmailVerificationURL es la pagina del frontend que recibe ?token=...
	EmailVerificationURL      string
	EmailVerificationTTL      time.Duration
	EmailVerificationCooldown time.Duration

	// PasswordResetURL es la pagina del frontend que recibe ?token=...
	PasswordResetURL      string
	PasswordResetTTL      time.Duration
	PasswordResetCooldown time.Duration

	// EmailChangeURL es la pagina del frontend que recibe ?token=...
	EmailChangeURL      string
	EmailChangeTTL      time.Duration
	EmailChangeCooldown time.Duration

	// AccountInvitationTTL es la vigencia del enlace para que una cuenta interna
	// nueva defina su contrasena (reutiliza PasswordResetURL).
	AccountInvitationTTL time.Duration

	// TermsVersion y PrivacyNoticeVersion son las versiones vigentes de los Terminos y
	// Condiciones y del aviso de privacidad. Al cambiarlas, las cuentas vuelven a tener
	// pendiente aceptarlas (COM-RN-59). Vacias: DefaultLegalVersion.
	TermsVersion         string
	PrivacyNoticeVersion string
}

type Service struct {
	users          user.Repository
	registration   RegistrationRepository
	sessions       SessionRepository
	roles          RoleRepository
	verifications  TokenStore
	passwordResets TokenStore
	emailChanges   EmailChangeRepository
	adminUsers     AdminUserRepository
	accounts       AccountRepository
	roleRequests   RoleRequestRepository
	consents       ConsentRepository
	mailer         EmailSender
	passwordHasher PasswordHasher
	tokenManager   TokenManager
	config         Config

	refreshSuccessors RefreshSuccessorStore

	audit AuditRepository

	// Hash de una contrasena al azar, calculado una vez, para que el inicio de sesion con
	// un correo que no existe tarde lo mismo que con uno que existe (no revela cuentas).
	dummyHashOnce sync.Once
	dummyHash     string
}

func NewService(
	deps Dependencies,
	config Config,
) *Service {
	return &Service{
		users:          deps.Users,
		registration:   deps.Registration,
		sessions:       deps.Sessions,
		roles:          deps.Roles,
		verifications:  deps.Verifications,
		passwordResets: deps.PasswordResets,
		emailChanges:   deps.EmailChanges,
		adminUsers:     deps.AdminUsers,
		accounts:       deps.Accounts,
		roleRequests:   deps.RoleRequests,
		consents:       deps.Consents,
		audit:          deps.Audit,
		mailer:         deps.Mailer,
		passwordHasher: deps.PasswordHasher,
		tokenManager:   deps.TokenManager,
		config:         config,

		refreshSuccessors: deps.RefreshSuccessors,
	}
}

func newUserResult(
	u *user.User,
	roles []string,
) UserResult {
	return UserResult{
		ID:                 u.ID.String(),
		Name:               u.Name,
		Username:           u.Username,
		Email:              u.Email,
		CountryCode:        u.CountryCode,
		ResidenceStateCode: u.ResidenceStateCode,
		PreferredLanguage:  u.PreferredLanguage,
		BirthYear:          u.BirthYear,
		AgeDeclaration:     u.AgeDeclaration,
		EmailVerified:      u.EmailVerifiedAt != nil,
		Roles:              roles,
		CreatedAt:          u.CreatedAt,
	}
}
