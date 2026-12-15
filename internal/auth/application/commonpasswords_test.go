package application

import (
	"errors"
	"testing"
)

func TestValidatePasswordRejectsWeakPasswords(t *testing.T) {
	for _, password := range []string{
		"12345678", "password", "PASSWORD", "aaaaaaaa", "qwertyui", "turismoapp",
		"abcdefgh", "98765432", "zzzzzzzzzzzz",
	} {
		if err := validatePassword(password); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("validatePassword(%q) = %v, want ErrInvalidInput", password, err)
		}
	}
}

func TestValidatePasswordAcceptsReasonablePasswords(t *testing.T) {
	for _, password := range []string{
		"Prueba-Segura-2026x", "mi perro come tacos", "Baja-Comondu-91", "x7#kLp2!",
	} {
		if err := validatePassword(password); err != nil {
			t.Errorf("validatePassword(%q) = %v, want nil", password, err)
		}
	}
}

func TestRoundDown(t *testing.T) {
	cases := []struct {
		n    int64
		step int
		want int64
	}{
		{0, 5, 0}, {4, 5, 0}, {5, 5, 5}, {6, 5, 5}, {9, 5, 5}, {10, 5, 10}, {7, 1, 7}, {7, 0, 7},
	}

	for _, c := range cases {
		if got := roundDown(c.n, c.step); got != c.want {
			t.Errorf("roundDown(%d, %d) = %d, want %d", c.n, c.step, got, c.want)
		}
	}
}
