package application

import (
	"fmt"
	"strings"
)

// Declaracion de edad (Terminos y Condiciones, art. 7; COM-RNF-SEG-11). No se verifica:
// se guarda lo que la persona declara y cuando, como constancia ante una infraccion.
// No limita los roles: un menor tambien puede ser propietario.
const (
	// AgeAdult: declara tener 18 anos o mas.
	AgeAdult = "ADULT"

	// AgeMinor: declara tener de 13 a 17 anos y el consentimiento de su madre, padre o
	// tutor. Los menores de 13 no pueden registrarse (el cliente no los deja continuar).
	AgeMinor = "MINOR"
)

// normalizeAgeDeclaration valida la declaracion. Declararse menor exige declarar
// tambien el consentimiento del tutor.
func normalizeAgeDeclaration(value string, guardianConsent bool) (string, error) {
	declaration := strings.ToUpper(strings.TrimSpace(value))

	switch declaration {
	case AgeAdult:
		return declaration, nil

	case AgeMinor:
		if !guardianConsent {
			return "", fmt.Errorf(
				"%w: guardian_consent is required when age_declaration is MINOR",
				ErrInvalidInput,
			)
		}

		return declaration, nil

	case "":
		return "", fmt.Errorf("%w: age_declaration is required", ErrInvalidInput)

	default:
		return "", fmt.Errorf(
			"%w: age_declaration must be ADULT or MINOR",
			ErrInvalidInput,
		)
	}
}

// nextAgeDeclaration decide si cambia la declaracion de una cuenta existente. Solo se
// avanza, como la edad: sin declaracion a cualquiera, o de MINOR a ADULT al cumplir 18.
// De ADULT no se vuelve a MINOR, para no alterar la constancia ya declarada.
func nextAgeDeclaration(
	current *string,
	value string,
	guardianConsent bool,
) (declaration string, changed bool, err error) {

	declaration, err = normalizeAgeDeclaration(value, guardianConsent)
	if err != nil {
		return "", false, err
	}

	if current == nil {
		return declaration, true, nil
	}

	if *current == declaration {
		return declaration, false, nil
	}

	if *current == AgeAdult {
		return "", false, fmt.Errorf(
			"%w: age_declaration cannot change from ADULT to MINOR",
			ErrInvalidInput,
		)
	}

	return declaration, true, nil
}
