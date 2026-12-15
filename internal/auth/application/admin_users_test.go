package application

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

// listaVacia es un repositorio que devuelve una pagina sin usuarios y recuerda el filtro.
type listaVacia struct {
	filtro UserFilter
	llamas int
}

func (l *listaVacia) List(_ context.Context, filter UserFilter) (*UserPage, error) {
	l.filtro = filter
	l.llamas++

	return &UserPage{Limit: filter.Limit, Offset: filter.Offset}, nil
}

func (l *listaVacia) SetStatus(context.Context, uuid.UUID, string) error { return nil }

// DEF-04-04: un rol que no existe responde ErrInvalidInput y ni siquiera consulta la
// base; los roles validos (en cualquier capitalizacion) pasan.
func TestListUsersValidaElRol(t *testing.T) {
	cases := []struct {
		role    string
		wantErr bool
	}{
		{role: "", wantErr: false},
		{role: "ADMINISTRATOR"},
		{role: "editor"},
		{role: " tourist "},
		{role: "PROPIETARY"},
		{role: "FOO", wantErr: true},
		{role: "ADMIN", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.role, func(t *testing.T) {
			repo := &listaVacia{}
			svc := NewService(Dependencies{AdminUsers: repo}, Config{})

			_, err := svc.ListUsers(context.Background(), UserFilter{Role: tc.role})

			if tc.wantErr {
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("esperaba ErrInvalidInput, obtuvo %v", err)
				}

				if repo.llamas != 0 {
					t.Fatalf("no debia consultar el repositorio con un rol invalido")
				}

				return
			}

			if err != nil {
				t.Fatalf("no esperaba error: %v", err)
			}
		})
	}
}
