package application

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

// Roles que puede tener una cuenta interna (TOURIST es solo de autoregistro).
var internalRoleLabels = map[string]string{
	"ADMINISTRATOR": "Administrador",
	"EDITOR":        "Editor",
	"PUBLISHER":     "Publicador",
	"SUPPORT":       "Soporte",
	"CERTIFIER":     "Certificador",
}

var validAccountStatuses = map[string]bool{
	"ACTIVE":    true,
	"SUSPENDED": true,
	"DISABLED":  true,
}

// Etiquetas de los roles que no son de personal.
var otherRoleLabels = map[string]string{
	"PROPIETARY": "Propietario de negocio",
	"TOURIST":    "Viajero",
}

// isKnownRole indica si el nombre (ya en mayusculas) es uno de los roles del sistema.
func isKnownRole(role string) bool {
	if _, ok := internalRoleLabels[role]; ok {
		return true
	}

	_, ok := otherRoleLabels[role]

	return ok
}

func roleLabel(role string) string {
	if label, ok := internalRoleLabels[role]; ok {
		return label
	}

	if label, ok := otherRoleLabels[role]; ok {
		return label
	}

	return role
}

// CreateInternalAccount crea la cuenta de un miembro del personal con un unico
// rol. No se define contrasena: la persona recibe una invitacion por correo con un
// enlace para elegirla (mismo mecanismo que la recuperacion de contrasena).
//
// Devuelve tambien si la invitacion se pudo enviar; si no, la cuenta queda creada y
// el administrador puede reenviarla.
func (s *Service) CreateInternalAccount(
	ctx context.Context,
	in InternalAccountInput,
) (*AdminUser, bool, error) {

	role := strings.ToUpper(strings.TrimSpace(in.Role))

	if _, ok := internalRoleLabels[role]; !ok {
		return nil, false, fmt.Errorf(
			"%w: role must be one of ADMINISTRATOR, EDITOR, PUBLISHER, SUPPORT, CERTIFIER",
			ErrInvalidInput,
		)
	}

	// Sin pais ni estado por defecto: quedan vacios (NULL) hasta que se indiquen.
	country := strings.TrimSpace(in.CountryCode)
	state := in.ResidenceStateCode

	// Contrasena aleatoria que nadie conoce: reutiliza la validacion del registro y
	// evita que la cuenta tenga una contrasena utilizable antes de la invitacion.
	unusable, err := randomSecret()
	if err != nil {
		return nil, false, err
	}

	req := normalizeSignUpInput(SignUpInput{
		Name:               in.Name,
		Username:           in.Username,
		Email:              in.Email,
		Password:           unusable,
		CountryCode:        country,
		ResidenceStateCode: state,
		PreferredLanguage:  in.PreferredLanguage,
	})

	if err := validateAccountFields(req); err != nil {
		return nil, false, err
	}

	if req.CountryCode != "" || req.ResidenceStateCode != nil {
		if err := validateResidence(req.CountryCode, req.ResidenceStateCode); err != nil {
			return nil, false, err
		}
	}

	if err := s.ensureAvailable(ctx, req.Email, req.Username); err != nil {
		return nil, false, err
	}

	hash, err := s.passwordHasher.Hash(req.Password)
	if err != nil {
		return nil, false, fmt.Errorf("hash password: %w", err)
	}

	account := &user.User{
		ID:                 uuid.New(),
		Name:               req.Name,
		Username:           req.Username,
		CountryCode:        req.CountryCode,
		ResidenceStateCode: req.ResidenceStateCode,
		PreferredLanguage:  req.PreferredLanguage,
		Email:              req.Email,
		PasswordHash:       hash,
		Status:             "ACTIVE",
	}

	if err := s.registration.CreateUserWithRole(ctx, account, role, nil); err != nil {
		if errors.Is(err, ErrDefaultRoleNotFound) {
			return nil, false, fmt.Errorf(
				"%w: the role %s does not exist",
				ErrInvalidInput,
				role,
			)
		}

		return nil, false, err
	}

	sent := true

	if err := s.sendInvitation(ctx, account, role); err != nil {
		sent = false

		slog.ErrorContext(
			ctx,
			"account invitation failed",
			"user_id", account.ID,
			"error", err,
		)
	}

	recordAudit(ctx, s.audit, nil, AuditAccountInvited, account.ID,
		map[string]any{"role": role, "invitation_sent": sent})

	return &AdminUser{
		ID:            account.ID,
		Name:          account.Name,
		Username:      account.Username,
		Email:         account.Email,
		CountryCode:   account.CountryCode,
		Status:        account.Status,
		EmailVerified: false,
		Roles:         []string{role},
		CreatedAt:     account.CreatedAt,
	}, sent, nil
}

func randomSecret() (string, error) {
	raw := make([]byte, 32)

	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate secret: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (s *Service) sendInvitation(
	ctx context.Context,
	account *user.User,
	role string,
) error {

	token, tokenHash, err := generateOpaqueToken()
	if err != nil {
		return err
	}

	if err := s.passwordResets.Save(
		ctx,
		account.ID,
		tokenHash,
		s.config.AccountInvitationTTL,
	); err != nil {
		return fmt.Errorf("save invitation token: %w", err)
	}

	return s.mailer.SendAccountInvitation(ctx, AccountInvitationEmail{
		To:        account.Email,
		Name:      account.Name,
		RoleLabel: roleLabel(role),
		Link:      s.passwordResetLink(token),
		ExpiresIn: s.config.AccountInvitationTTL,
	})
}

// ResendInvitation reenvia la invitacion a una cuenta interna que aun no definio
// su contrasena (su correo sigue sin verificar).
func (s *Service) ResendInvitation(
	ctx context.Context,
	targetID uuid.UUID,
) error {

	account, err := s.users.FindByID(ctx, targetID)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return ErrTargetUserNotFound
		}

		return fmt.Errorf("find user: %w", err)
	}

	if account.EmailVerifiedAt != nil {
		return ErrInvitationNotNeeded
	}

	allowed, err := s.passwordResets.AllowSend(
		ctx,
		account.ID,
		s.config.PasswordResetCooldown,
	)
	if err != nil {
		return fmt.Errorf("check invitation cooldown: %w", err)
	}

	if !allowed {
		return ErrInvitationCooldown
	}

	roles, err := s.roles.GetUserRoles(ctx, account.ID)
	if err != nil {
		return fmt.Errorf("get user roles: %w", err)
	}

	role := ""

	for _, name := range roles {
		if _, internal := internalRoleLabels[name]; internal {
			role = name

			break
		}
	}

	if err := s.sendInvitation(ctx, account, role); err != nil {
		return err
	}

	recordAudit(ctx, s.audit, nil, AuditInvitationResent, account.ID, map[string]any{"role": role})

	return nil
}

// ListUsers devuelve una pagina de usuarios con filtros por texto, rol y estado.
func (s *Service) ListUsers(
	ctx context.Context,
	filter UserFilter,
) (*UserPage, error) {

	filter.Query = strings.TrimSpace(filter.Query)
	filter.Role = strings.ToUpper(strings.TrimSpace(filter.Role))
	filter.Status = strings.ToUpper(strings.TrimSpace(filter.Status))

	if filter.Status != "" && !validAccountStatuses[filter.Status] {
		return nil, fmt.Errorf(
			"%w: status must be ACTIVE, SUSPENDED or DISABLED",
			ErrInvalidInput,
		)
	}

	// Un rol que no existe es un error del cliente, no una lista vacia (DEF-04-04).
	if filter.Role != "" && !isKnownRole(filter.Role) {
		return nil, fmt.Errorf(
			"%w: role must be one of the known roles",
			ErrInvalidInput,
		)
	}

	if filter.Limit <= 0 {
		filter.Limit = 20
	}

	if filter.Limit > 100 {
		filter.Limit = 100
	}

	if filter.Offset < 0 {
		filter.Offset = 0
	}

	return s.adminUsers.List(ctx, filter)
}

// SetUserStatus suspende, deshabilita o reactiva una cuenta sin borrar sus
// registros historicos. Al desactivarla se cierran todas sus sesiones.
func (s *Service) SetUserStatus(
	ctx context.Context,
	actorID uuid.UUID,
	targetID uuid.UUID,
	status string,
) error {

	status = strings.ToUpper(strings.TrimSpace(status))

	if !validAccountStatuses[status] {
		return fmt.Errorf(
			"%w: status must be ACTIVE, SUSPENDED or DISABLED",
			ErrInvalidInput,
		)
	}

	if actorID == targetID {
		return ErrCannotChangeOwnStatus
	}

	if _, err := s.users.FindByID(ctx, targetID); err != nil {
		if errors.Is(err, user.ErrNotFound) {
			return ErrTargetUserNotFound
		}

		return fmt.Errorf("find user: %w", err)
	}

	if err := s.adminUsers.SetStatus(ctx, targetID, status); err != nil {
		return err
	}

	recordAudit(ctx, s.audit, &actorID, AuditUserStatusChanged, targetID,
		map[string]any{"status": status})

	if status != "ACTIVE" {
		if err := s.sessions.RevokeAllForUser(ctx, targetID); err != nil {
			return fmt.Errorf("revoke user sessions: %w", err)
		}
	}

	return nil
}
