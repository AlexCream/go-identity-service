// Genera la clave Ed25519 con la que el servicio firma los access tokens.
//
//	go run ./cmd/genkey                 # imprime el PEM en pantalla
//	go run ./cmd/genkey -out jwt.pem    # lo guarda en un archivo (permisos 0600)
//
// Despues define JWT_PRIVATE_KEY_FILE con la ruta del archivo. No versiones la clave.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/AlexCream/go-identity-service/internal/auth/security"
)

func main() {
	out := flag.String("out", "", "archivo donde guardar la clave (por defecto, imprime en pantalla)")
	flag.Parse()

	pemData, err := security.GenerateKeyPEM()
	if err != nil {
		log.Fatal(err)
	}

	if *out == "" {
		fmt.Print(string(pemData))

		return
	}

	// O_EXCL: no sobrescribe una clave existente (invalidaria todos los tokens).
	file, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		log.Fatalf("no se pudo crear %s: %v", *out, err)
	}

	defer file.Close()

	if _, err := file.Write(pemData); err != nil {
		log.Fatal(err)
	}

	fmt.Printf("Clave guardada en %s. Define JWT_PRIVATE_KEY_FILE=%s\n", *out, *out)
}
