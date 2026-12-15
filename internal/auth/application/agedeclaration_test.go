package application

import (
	"errors"
	"testing"
)

func TestNormalizeAgeDeclaration(t *testing.T) {
	cases := []struct {
		name    string
		value   string
		consent bool
		want    string
		wantErr bool
	}{
		{name: "adulto", value: "ADULT", want: AgeAdult},
		{name: "minusculas y espacios", value: "  adult ", want: AgeAdult},
		{name: "menor con consentimiento", value: "MINOR", consent: true, want: AgeMinor},
		{name: "menor sin consentimiento", value: "MINOR", wantErr: true},
		{name: "vacia", value: "", wantErr: true},
		{name: "desconocida", value: "CHILD", consent: true, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeAgeDeclaration(tc.value, tc.consent)

			if tc.wantErr {
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("expected ErrInvalidInput, got %q, %v", got, err)
				}

				return
			}

			if err != nil || got != tc.want {
				t.Fatalf("expected %q, got %q, %v", tc.want, got, err)
			}
		})
	}
}

func TestNextAgeDeclarationOnlyMovesForward(t *testing.T) {
	adult := AgeAdult
	minor := AgeMinor

	cases := []struct {
		name        string
		current     *string
		value       string
		consent     bool
		want        string
		wantChanged bool
		wantErr     bool
	}{
		{name: "sin declaracion a adulto", current: nil, value: AgeAdult, want: AgeAdult, wantChanged: true},
		{name: "sin declaracion a menor", current: nil, value: AgeMinor, consent: true, want: AgeMinor, wantChanged: true},
		{name: "menor cumple 18", current: &minor, value: AgeAdult, want: AgeAdult, wantChanged: true},
		{name: "misma declaracion", current: &adult, value: AgeAdult, want: AgeAdult},
		{name: "adulto no vuelve a menor", current: &adult, value: AgeMinor, consent: true, wantErr: true},
		{name: "menor sin consentimiento", current: nil, value: AgeMinor, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, changed, err := nextAgeDeclaration(tc.current, tc.value, tc.consent)

			if tc.wantErr {
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("expected ErrInvalidInput, got %q, %v", got, err)
				}

				return
			}

			if err != nil || got != tc.want || changed != tc.wantChanged {
				t.Fatalf(
					"expected %q (changed %v), got %q (changed %v), %v",
					tc.want, tc.wantChanged, got, changed, err,
				)
			}
		})
	}
}
