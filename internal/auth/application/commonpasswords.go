package application

import (
	"strings"
)

// commonPasswords son contrasenas de 8 caracteres o mas que aparecen entre las mas usadas
// en filtraciones publicas, mas algunas obvias para este sistema. Se rechazan aunque
// cumplan la longitud minima (NIST SP 800-63B, seccion 5.1.1.2). Se comparan en
// minusculas.
var commonPasswords = map[string]struct{}{}

func init() {
	for _, p := range strings.Fields(`
		12345678 123456789 1234567890 12345678910 11111111 00000000 88888888 87654321
		123123123 12341234 11223344 1qaz2wsx 1q2w3e4r 1q2w3e4r5t q1w2e3r4 qwerty123
		qwertyui qwertyuiop asdfghjk asdfghjkl zxcvbnm1 zaq12wsx password password1
		password12 password123 passw0rd p@ssw0rd p@ssword contrasena contrasena1
		contraseña contraseña1 iloveyou iloveyou1 sunshine princess football baseball
		superman batman123 welcome1 welcome123 letmein1 trustno1 starwars dragon123
		monkey123 abc12345 abcd1234 abcdefgh aa123456 a1234567 a12345678 admin123
		administrador administrator changeme default1 secret123 master123 mexico123
		mexico2024 mexico2025 mexico2026 teamo123 tequiero corazon1 amorcito
		comondu comondu1 turismoapp turismoapp1 constitucion baja2026
	`) {
		commonPasswords[p] = struct{}{}
	}
}

// isWeakPassword dice si la contrasena es demasiado facil de adivinar: esta en la lista
// de comunes, repite un solo caracter o es una secuencia de digitos o letras.
func isWeakPassword(password string) bool {
	lower := strings.ToLower(password)

	if _, found := commonPasswords[lower]; found {
		return true
	}

	runes := []rune(lower)

	repeated, ascending, descending := true, true, true

	for i := 1; i < len(runes); i++ {
		if runes[i] != runes[0] {
			repeated = false
		}

		if runes[i] != runes[i-1]+1 {
			ascending = false
		}

		if runes[i] != runes[i-1]-1 {
			descending = false
		}
	}

	return repeated || ascending || descending
}
