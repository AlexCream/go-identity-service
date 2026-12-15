package user

import (
	"time"

	"github.com/google/uuid"
)

type User struct {
	ID uuid.UUID

	Name               string
	Username           string
	CountryCode        string
	ResidenceStateCode *string
	PreferredLanguage  *string
	BirthYear          *int

	// AgeDeclaration es lo que la persona declaro sobre su edad (ADULT o MINOR) y
	// AgeDeclaredAt cuando; ambos nil si aun no declara (cuentas antiguas o internas).
	AgeDeclaration *string
	AgeDeclaredAt  *time.Time

	Email        string
	PasswordHash string
	Status       string

	EmailVerifiedAt *time.Time
	LastLoginAt     *time.Time

	CreatedAt time.Time
	UpdatedAt time.Time
	DeletedAt *time.Time
}
