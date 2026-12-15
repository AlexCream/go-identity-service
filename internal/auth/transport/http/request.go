package httptransport

import "github.com/AlexCream/go-identity-service/internal/auth/application"

type signUpRequest struct {
	Name               string  `json:"name"`
	Username           string  `json:"username"`
	CountryCode        string  `json:"country_code"`
	ResidenceStateCode *string `json:"residence_state_code,omitempty"`
	PreferredLanguage  *string `json:"preferred_language,omitempty"`
	Email              string  `json:"email"`
	Password           string  `json:"password"`
	// AgeDeclaration es ADULT (18 o mas) o MINOR (13 a 17, con guardian_consent).
	AgeDeclaration  string `json:"age_declaration"`
	GuardianConsent bool   `json:"guardian_consent"`
	// AcceptLegal acepta la version vigente de los Terminos y del aviso de privacidad.
	AcceptLegal bool `json:"accept_legal"`
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (r signUpRequest) toInput() application.SignUpInput {
	return application.SignUpInput{
		Name:               r.Name,
		Username:           r.Username,
		CountryCode:        r.CountryCode,
		ResidenceStateCode: r.ResidenceStateCode,
		PreferredLanguage:  r.PreferredLanguage,
		Email:              r.Email,
		Password:           r.Password,
		AgeDeclaration:     r.AgeDeclaration,
		GuardianConsent:    r.GuardianConsent,
		AcceptLegal:        r.AcceptLegal,
	}
}

func (r loginRequest) toInput(userAgent string) application.LoginInput {
	return application.LoginInput{
		Email:     r.Email,
		Password:  r.Password,
		UserAgent: userAgent,
	}
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type logoutRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type verifyEmailRequest struct {
	Token string `json:"token"`
}

type forgotPasswordRequest struct {
	Email string `json:"email"`
}

type resetPasswordRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type requestEmailChangeRequest struct {
	NewEmail        string `json:"new_email"`
	CurrentPassword string `json:"current_password"`
}

type confirmEmailChangeRequest struct {
	Token string `json:"token"`
}

// updateProfileRequest es una actualizacion parcial: los campos ausentes no cambian.
// Un texto vacio borra el valor opcional y birth_year 0 lo borra.
type updateProfileRequest struct {
	Name               *string `json:"name"`
	Username           *string `json:"username"`
	CountryCode        *string `json:"country_code"`
	ResidenceStateCode *string `json:"residence_state_code"`
	PreferredLanguage  *string `json:"preferred_language"`
	BirthYear          *int    `json:"birth_year"`
	// AgeDeclaration solo avanza: sin declaracion a ADULT o MINOR, o de MINOR a ADULT.
	AgeDeclaration  *string `json:"age_declaration"`
	GuardianConsent bool    `json:"guardian_consent"`
}

type deleteAccountRequest struct {
	CurrentPassword string `json:"current_password"`
}
