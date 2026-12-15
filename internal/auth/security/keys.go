package security

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// GenerateKeyPEM crea una clave Ed25519 nueva y la devuelve en PEM (PKCS#8).
func GenerateKeyPEM() ([]byte, error) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}

	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}

	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

// ParsePrivateKeyPEM lee una clave privada Ed25519 en PEM (PKCS#8). Acepta saltos
// de linea escapados como "\n" para poder guardarla en una variable de entorno.
func ParsePrivateKeyPEM(data string) (ed25519.PrivateKey, error) {
	data = strings.ReplaceAll(strings.TrimSpace(data), `\n`, "\n")

	block, _ := pem.Decode([]byte(data))
	if block == nil {
		return nil, errors.New("the private key is not valid PEM")
	}

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}

	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("the private key must be an Ed25519 key")
	}

	return key, nil
}

// LoadPrivateKey obtiene la clave de firma desde, en este orden:
// la ruta de un archivo PEM, el PEM en una variable, o (solo si
// allowEphemeral) una clave nueva en memoria que deja de ser valida al reiniciar.
func LoadPrivateKey(
	file string,
	inlinePEM string,
	allowEphemeral bool,
) (key ed25519.PrivateKey, ephemeral bool, err error) {

	switch {
	case file != "":
		content, err := os.ReadFile(file)
		if err != nil {
			return nil, false, fmt.Errorf("read JWT private key file: %w", err)
		}

		key, err := ParsePrivateKeyPEM(string(content))

		return key, false, err

	case inlinePEM != "":
		key, err := ParsePrivateKeyPEM(inlinePEM)

		return key, false, err

	case allowEphemeral:
		_, key, err := ed25519.GenerateKey(rand.Reader)

		return key, true, err
	}

	return nil, false, errors.New(
		"no JWT signing key: set JWT_PRIVATE_KEY_FILE or JWT_PRIVATE_KEY " +
			"(generate one with: go run ./cmd/genkey)",
	)
}
