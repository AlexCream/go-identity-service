package application

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/AlexCream/go-identity-service/internal/user"
	"github.com/google/uuid"
)

// Aceptaciones y permisos de la cuenta (COM-RN-59). Se guardan como historial: cada
// decision es una fila nueva y la vigente es la mas reciente de cada tipo.
const (
	// ConsentTerms: Terminos y Condiciones de Uso.
	ConsentTerms = "TERMS"

	// ConsentPrivacyNotice: aviso de privacidad.
	ConsentPrivacyNotice = "PRIVACY_NOTICE"
)

// DefaultLegalVersion es la version de los documentos si la configuracion no indica otra.
const DefaultLegalVersion = "2026-11-17"

// Consent es una decision registrada: que se acepto (o retiro), en que version y cuando.
type Consent struct {
	Type      string
	Version   string
	Granted   bool
	CreatedAt time.Time
}

// ConsentStatus es la situacion de un documento obligatorio para una cuenta: la version
// vigente, la ultima que acepto y si le falta aceptar la vigente.
type ConsentStatus struct {
	Type            string
	CurrentVersion  string
	AcceptedVersion *string
	AcceptedAt      *time.Time
	Pending         bool
}

// requiredConsents son los documentos que toda cuenta debe aceptar, en su version vigente.
func (s *Service) requiredConsents() []Consent {
	return []Consent{
		{Type: ConsentTerms, Version: legalVersion(s.config.TermsVersion), Granted: true},
		{Type: ConsentPrivacyNotice, Version: legalVersion(s.config.PrivacyNoticeVersion), Granted: true},
	}
}

func legalVersion(configured string) string {
	if version := strings.TrimSpace(configured); version != "" {
		return version
	}

	return DefaultLegalVersion
}

// ListConsents devuelve la situacion de cada documento obligatorio para la cuenta.
func (s *Service) ListConsents(
	ctx context.Context,
	userID uuid.UUID,
) ([]ConsentStatus, error) {

	if _, err := s.activeUser(ctx, userID); err != nil {
		return nil, err
	}

	return s.consentStatus(ctx, userID)
}

// AcceptConsents registra que la cuenta acepta la version vigente de los documentos
// indicados; sin tipos, acepta todos los que tenga pendientes. Aceptar algo que ya
// estaba aceptado en la version vigente no agrega filas.
func (s *Service) AcceptConsents(
	ctx context.Context,
	userID uuid.UUID,
	types []string,
) ([]ConsentStatus, error) {

	if _, err := s.activeUser(ctx, userID); err != nil {
		return nil, err
	}

	required := s.requiredConsents()

	requested := make([]string, 0, len(types))
	for _, value := range types {
		consentType := strings.ToUpper(strings.TrimSpace(value))

		if !slices.ContainsFunc(required, func(c Consent) bool { return c.Type == consentType }) {
			return nil, fmt.Errorf(
				"%w: consent type must be %s or %s",
				ErrInvalidInput,
				ConsentTerms,
				ConsentPrivacyNotice,
			)
		}

		requested = append(requested, consentType)
	}

	status, err := s.consentStatus(ctx, userID)
	if err != nil {
		return nil, err
	}

	var toRecord []Consent

	for i, item := range status {
		if !item.Pending {
			continue
		}

		if len(requested) > 0 && !slices.Contains(requested, item.Type) {
			continue
		}

		toRecord = append(toRecord, required[i])
	}

	if len(toRecord) == 0 {
		return status, nil
	}

	if err := s.consents.Record(ctx, userID, toRecord); err != nil {
		return nil, fmt.Errorf("record consents: %w", err)
	}

	return s.consentStatus(ctx, userID)
}

// consentStatus compara la ultima decision de cada documento con su version vigente.
func (s *Service) consentStatus(
	ctx context.Context,
	userID uuid.UUID,
) ([]ConsentStatus, error) {

	latest, err := s.consents.Latest(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("find consents: %w", err)
	}

	required := s.requiredConsents()
	status := make([]ConsentStatus, 0, len(required))

	for _, doc := range required {
		item := ConsentStatus{
			Type:           doc.Type,
			CurrentVersion: doc.Version,
			Pending:        true,
		}

		index := slices.IndexFunc(latest, func(c Consent) bool { return c.Type == doc.Type })
		if index >= 0 && latest[index].Granted {
			version := latest[index].Version
			acceptedAt := latest[index].CreatedAt

			item.AcceptedVersion = &version
			item.AcceptedAt = &acceptedAt
			item.Pending = version != doc.Version
		}

		status = append(status, item)
	}

	return status, nil
}

// activeUser busca la cuenta y comprueba que este activa.
func (s *Service) activeUser(ctx context.Context, userID uuid.UUID) (*user.User, error) {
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

	return u, nil
}
