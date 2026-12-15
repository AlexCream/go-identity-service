// Comando para asignar un rol a un usuario existente desde la terminal.
// Sirve para crear el primer ADMINISTRATOR, que luego asigna el resto por API.
//
//	go run ./cmd/grantrole -email admin@example.com -role ADMINISTRATOR
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"strings"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/AlexCream/go-identity-service/internal/infrastructure/postgres"
	"github.com/AlexCream/go-identity-service/internal/user"
)

func main() {
	email := flag.String("email", "", "correo del usuario")
	role := flag.String("role", application.AdministratorRole, "rol a asignar")
	flag.Parse()

	databaseURL := os.Getenv("DATABASE_URL")

	if databaseURL == "" {
		log.Fatal("DATABASE_URL is not defined")
	}

	if *email == "" {
		log.Fatal("-email is required")
	}

	ctx := context.Background()

	db, err := postgres.NewPool(ctx, databaseURL)
	if err != nil {
		log.Fatal(err)
	}

	defer db.Close()

	u, err := postgres.NewUserRepository(db).FindByEmail(
		ctx,
		strings.ToLower(strings.TrimSpace(*email)),
	)
	if err != nil {
		if errors.Is(err, user.ErrNotFound) {
			log.Fatalf("no existe un usuario con el correo %q", *email)
		}

		log.Fatal(err)
	}

	roleName := strings.ToUpper(strings.TrimSpace(*role))

	// assigned_by nil: asignacion hecha por el sistema.
	err = postgres.NewRoleRepository(db).AssignRole(ctx, u.ID, roleName, nil)
	if err != nil {
		if errors.Is(err, application.ErrRoleNotFound) {
			log.Fatalf("el rol %q no existe (¿aplicaste las migraciones?)", roleName)
		}

		log.Fatal(err)
	}

	log.Printf("rol %s asignado a %s", roleName, u.Email)
}
