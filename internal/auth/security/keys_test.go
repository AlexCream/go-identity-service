package security

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGeneratedKeyRoundTrips(t *testing.T) {
	pemData, err := GenerateKeyPEM()
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(pemData), "BEGIN PRIVATE KEY") {
		t.Fatalf("unexpected PEM: %s", pemData)
	}

	key, err := ParsePrivateKeyPEM(string(pemData))
	if err != nil {
		t.Fatalf("the generated key must parse: %v", err)
	}

	// Se puede usar para firmar.
	if _, err := NewJWTManager(key, "x", 1); err != nil {
		t.Fatal(err)
	}
}

func TestParseAcceptsEscapedNewlines(t *testing.T) {
	pemData, _ := GenerateKeyPEM()

	oneLine := strings.ReplaceAll(strings.TrimSpace(string(pemData)), "\n", `\n`)

	if _, err := ParsePrivateKeyPEM(oneLine); err != nil {
		t.Fatalf("a PEM with literal \\n (env var) must parse: %v", err)
	}
}

func TestParseRejectsInvalidAndNonEd25519Keys(t *testing.T) {
	if _, err := ParsePrivateKeyPEM("no es pem"); err == nil {
		t.Error("garbage must be rejected")
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	der, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	rsaPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	if _, err := ParsePrivateKeyPEM(string(rsaPEM)); err == nil ||
		!strings.Contains(err.Error(), "Ed25519") {
		t.Errorf("an RSA key must be rejected explaining why, got %v", err)
	}
}

func TestLoadPrivateKeySources(t *testing.T) {
	pemData, _ := GenerateKeyPEM()
	path := filepath.Join(t.TempDir(), "jwt.pem")

	if err := os.WriteFile(path, pemData, 0o600); err != nil {
		t.Fatal(err)
	}

	fromFile, ephemeral, err := LoadPrivateKey(path, "", false)
	if err != nil || ephemeral {
		t.Fatalf("file: %v (ephemeral=%v)", err, ephemeral)
	}

	fromInline, ephemeral, err := LoadPrivateKey("", string(pemData), false)
	if err != nil || ephemeral || !fromFile.Equal(fromInline) {
		t.Fatalf("inline must load the same key: %v", err)
	}

	// El archivo tiene prioridad sobre la variable.
	other, _ := GenerateKeyPEM()

	preferred, _, err := LoadPrivateKey(path, string(other), false)
	if err != nil || !preferred.Equal(fromFile) {
		t.Fatalf("the file must take precedence: %v", err)
	}

	if _, _, err := LoadPrivateKey(filepath.Join(t.TempDir(), "no-existe.pem"), "", false); err == nil {
		t.Error("a missing file must fail")
	}
}

func TestLoadPrivateKeyEphemeralOnlyWhenAllowed(t *testing.T) {
	_, _, err := LoadPrivateKey("", "", false)
	if err == nil || !strings.Contains(err.Error(), "genkey") {
		t.Fatalf("without a key the error must explain how to create one, got %v", err)
	}

	key, ephemeral, err := LoadPrivateKey("", "", true)
	if err != nil || !ephemeral || len(key) == 0 {
		t.Fatalf("an ephemeral key must be generated when allowed: %v", err)
	}
}
