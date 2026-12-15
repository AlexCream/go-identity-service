package httptransport

import (
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
)

type userResponse struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	Username           string    `json:"username"`
	Email              string    `json:"email"`
	CountryCode        *string   `json:"country_code"`
	ResidenceStateCode *string   `json:"residence_state_code"`
	PreferredLanguage  *string   `json:"preferred_language"`
	BirthYear          *int      `json:"birth_year"`
	AgeDeclaration     *string   `json:"age_declaration"`
	EmailVerified      bool      `json:"email_verified"`
	Roles              []string  `json:"roles"`
	CreatedAt          time.Time `json:"created_at"`
}

type tokenResponse struct {
	AccessToken      string    `json:"access_token"`
	TokenType        string    `json:"token_type"`
	ExpiresAt        time.Time `json:"expires_at"`
	RefreshToken     string    `json:"refresh_token"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
}

type loginResponse struct {
	User userResponse `json:"user"`
	tokenResponse
}

type errorResponse struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// nullableString devuelve nil para la cadena vacia, para que el JSON lleve null.
func nullableString(s string) *string {
	if s == "" {
		return nil
	}

	return &s
}

func newUserResponse(u application.UserResult) userResponse {
	roles := u.Roles
	if roles == nil {
		roles = []string{}
	}

	return userResponse{
		ID:                 u.ID,
		Name:               u.Name,
		Username:           u.Username,
		Email:              u.Email,
		CountryCode:        nullableString(u.CountryCode),
		ResidenceStateCode: u.ResidenceStateCode,
		PreferredLanguage:  u.PreferredLanguage,
		BirthYear:          u.BirthYear,
		AgeDeclaration:     u.AgeDeclaration,
		CreatedAt:          u.CreatedAt,
		EmailVerified:      u.EmailVerified,
		Roles:              roles,
	}
}

func newTokenResponse(t application.TokenResult) tokenResponse {
	return tokenResponse{
		AccessToken:      t.AccessToken,
		TokenType:        t.TokenType,
		ExpiresAt:        t.ExpiresAt,
		RefreshToken:     t.RefreshToken,
		RefreshExpiresAt: t.RefreshExpiresAt,
	}
}

func newLoginResponse(r *application.LoginResult) loginResponse {
	return loginResponse{
		User:          newUserResponse(r.User),
		tokenResponse: newTokenResponse(r.TokenResult),
	}
}

type roleResponse struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type userRolesResponse struct {
	UserID string   `json:"user_id"`
	Roles  []string `json:"roles"`
}

type pendingEmailChangeResponse struct {
	NewEmail  string    `json:"new_email"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}
