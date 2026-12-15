package security

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const testIssuer = "turismoapp-api"

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func newManager(t *testing.T, key ed25519.PrivateKey) *JWTManager {
	t.Helper()

	manager, err := NewJWTManager(key, testIssuer, 15*time.Minute)
	if err != nil {
		t.Fatalf("create JWT manager: %v", err)
	}

	return manager
}

func TestGenerateAndValidateCarriesUserAndRoles(t *testing.T) {
	manager := newManager(t, newKey(t))
	userID := uuid.New()

	generated, err := manager.GenerateAccessToken(userID, []string{"EDITOR", "TOURIST"}, false, uuid.New())
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}

	claims, err := manager.ValidateAccessToken(generated.Value)
	if err != nil {
		t.Fatalf("validate access token: %v", err)
	}

	if claims.UserID != userID {
		t.Fatalf("expected user %s, got %s", userID, claims.UserID)
	}

	if !slices.Equal(claims.Roles, []string{"EDITOR", "TOURIST"}) {
		t.Fatalf("roles must travel in the token, got %v", claims.Roles)
	}

	if claims.TokenID == "" || !claims.ExpiresAt.After(time.Now()) {
		t.Fatalf("unexpected claims %+v", claims)
	}
}

func TestNilRolesBecomeAnEmptyList(t *testing.T) {
	manager := newManager(t, newKey(t))

	generated, _ := manager.GenerateAccessToken(uuid.New(), nil, false, uuid.New())
	claims, err := manager.ValidateAccessToken(generated.Value)

	if err != nil || claims.Roles == nil || len(claims.Roles) != 0 {
		t.Fatalf("expected an empty (non-nil) roles list, got %v (%v)", claims.Roles, err)
	}
}

func TestTokenIsSignedWithEdDSAAndKeyID(t *testing.T) {
	manager := newManager(t, newKey(t))

	generated, _ := manager.GenerateAccessToken(uuid.New(), nil, false, uuid.New())

	token, _, err := jwt.NewParser().ParseUnverified(generated.Value, &Claims{})
	if err != nil {
		t.Fatal(err)
	}

	if token.Method.Alg() != "EdDSA" {
		t.Fatalf("expected EdDSA, got %s", token.Method.Alg())
	}

	if token.Header["kid"] != manager.KeyID() || manager.KeyID() == "" {
		t.Fatalf("kid header must be the key id, got %v", token.Header["kid"])
	}
}

func TestRejectsTokenSignedByAnotherKey(t *testing.T) {
	signer := newManager(t, newKey(t))
	verifier := newManager(t, newKey(t))

	generated, _ := signer.GenerateAccessToken(uuid.New(), nil, false, uuid.New())

	if _, err := verifier.ValidateAccessToken(generated.Value); !errors.Is(
		err,
		application.ErrInvalidToken,
	) {
		t.Fatalf("expected ErrInvalidToken, got %v", err)
	}
}

func TestRejectsTamperedPayload(t *testing.T) {
	manager := newManager(t, newKey(t))

	generated, _ := manager.GenerateAccessToken(uuid.New(), []string{"TOURIST"}, false, uuid.New())

	parts := strings.Split(generated.Value, ".")

	forged, _ := json.Marshal(map[string]any{
		"sub":   uuid.NewString(),
		"iss":   testIssuer,
		"exp":   time.Now().Add(time.Hour).Unix(),
		"roles": []string{"ADMINISTRATOR"},
	})

	parts[1] = base64.RawURLEncoding.EncodeToString(forged)

	if _, err := manager.ValidateAccessToken(strings.Join(parts, ".")); err == nil {
		t.Fatal("a token with an altered payload (privilege escalation) must be rejected")
	}
}

// Ataque de confusion de algoritmo: firmar con HS256 usando la clave publica
// (que es publica) como secreto no debe producir un token valido.
func TestRejectsHS256SignedWithThePublicKey(t *testing.T) {
	key := newKey(t)
	manager := newManager(t, key)

	publicKey := key.Public().(ed25519.PublicKey)

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, Claims{
		Roles: []string{"ADMINISTRATOR"},
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   uuid.NewString(),
			Issuer:    testIssuer,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	})

	signed, err := token.SignedString([]byte(publicKey))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := manager.ValidateAccessToken(signed); err == nil {
		t.Fatal("an HS256 token must be rejected")
	}
}

func TestRejectsNoneAlgorithm(t *testing.T) {
	manager := newManager(t, newKey(t))

	token := jwt.NewWithClaims(jwt.SigningMethodNone, Claims{
		Roles: []string{"ADMINISTRATOR"},
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   uuid.NewString(),
			Issuer:    testIssuer,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	})

	signed, err := token.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := manager.ValidateAccessToken(signed); err == nil {
		t.Fatal("an unsigned token must be rejected")
	}
}

func TestRejectsExpiredWrongIssuerAndMissingExpiry(t *testing.T) {
	key := newKey(t)
	manager := newManager(t, key)

	sign := func(claims jwt.RegisteredClaims) string {
		token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, Claims{RegisteredClaims: claims})

		signed, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}

		return signed
	}

	valid := jwt.RegisteredClaims{
		Subject:   uuid.NewString(),
		Issuer:    testIssuer,
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}

	if _, err := manager.ValidateAccessToken(sign(valid)); err != nil {
		t.Fatalf("the control token must be valid: %v", err)
	}

	expired := valid
	expired.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Minute))

	wrongIssuer := valid
	wrongIssuer.Issuer = "otro-servicio"

	noExpiry := valid
	noExpiry.ExpiresAt = nil

	badSubject := valid
	badSubject.Subject = "no-es-uuid"

	for name, claims := range map[string]jwt.RegisteredClaims{
		"expired":      expired,
		"wrong issuer": wrongIssuer,
		"no expiry":    noExpiry,
		"bad subject":  badSubject,
	} {
		if _, err := manager.ValidateAccessToken(sign(claims)); err == nil {
			t.Errorf("%s token must be rejected", name)
		}
	}
}

func TestNewJWTManagerValidatesInputs(t *testing.T) {
	key := newKey(t)

	if _, err := NewJWTManager(ed25519.PrivateKey("corta"), testIssuer, time.Minute); err == nil {
		t.Error("an invalid key must be rejected")
	}

	if _, err := NewJWTManager(key, "", time.Minute); err == nil {
		t.Error("an empty issuer must be rejected")
	}

	if _, err := NewJWTManager(key, testIssuer, 0); err == nil {
		t.Error("a zero TTL must be rejected")
	}
}

func TestJWKSPublishesOnlyThePublicKey(t *testing.T) {
	key := newKey(t)
	manager := newManager(t, key)

	body, err := manager.JWKS()
	if err != nil {
		t.Fatal(err)
	}

	var document struct {
		Keys []map[string]string `json:"keys"`
	}

	if err := json.Unmarshal(body, &document); err != nil {
		t.Fatal(err)
	}

	if len(document.Keys) != 1 {
		t.Fatalf("expected one key, got %d", len(document.Keys))
	}

	jwk := document.Keys[0]

	for field, want := range map[string]string{
		"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": manager.KeyID(),
	} {
		if jwk[field] != want {
			t.Errorf("%s: expected %q, got %q", field, want, jwk[field])
		}
	}

	x, err := base64.RawURLEncoding.DecodeString(jwk["x"])
	if err != nil || !ed25519.PublicKey(x).Equal(key.Public()) {
		t.Fatalf("x must be the public key (%v)", err)
	}

	// Nunca debe aparecer material privado.
	if _, leaked := jwk["d"]; leaked || strings.Contains(string(body), base64.RawURLEncoding.EncodeToString(key.Seed())) {
		t.Fatal("the JWKS must not contain the private key")
	}

	// Un verificador externo solo con el JWKS puede validar los tokens.
	generated, _ := manager.GenerateAccessToken(uuid.New(), []string{"EDITOR"}, false, uuid.New())

	external, err := jwt.NewParser(jwt.WithValidMethods([]string{"EdDSA"})).Parse(
		generated.Value,
		func(*jwt.Token) (any, error) { return ed25519.PublicKey(x), nil },
	)
	if err != nil || !external.Valid {
		t.Fatalf("an external verifier using only the JWKS must accept the token: %v", err)
	}
}

func TestKeyIDIsStableAndDependsOnTheKey(t *testing.T) {
	key := newKey(t)

	if newManager(t, key).KeyID() != newManager(t, key).KeyID() {
		t.Fatal("the same key must always have the same kid")
	}

	if newManager(t, key).KeyID() == newManager(t, newKey(t)).KeyID() {
		t.Fatal("different keys must have different kids")
	}
}

func TestEmailVerifiedTravelsInTheToken(t *testing.T) {
	manager := newManager(t, newKey(t))

	for _, verified := range []bool{true, false} {
		generated, err := manager.GenerateAccessToken(uuid.New(), nil, verified, uuid.New())
		if err != nil {
			t.Fatalf("generate access token: %v", err)
		}

		claims, err := manager.ValidateAccessToken(generated.Value)
		if err != nil {
			t.Fatalf("validate access token: %v", err)
		}

		if claims.EmailVerified != verified {
			t.Fatalf("expected email_verified=%v, got %v", verified, claims.EmailVerified)
		}
	}
}

// Un token sin el claim (emitido antes de esta version) se lee como no verificado.
func TestTokenWithoutEmailVerifiedClaimIsUnverified(t *testing.T) {
	key := newKey(t)
	manager := newManager(t, key)

	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"sub":   uuid.NewString(),
		"iss":   testIssuer,
		"exp":   time.Now().Add(time.Minute).Unix(),
		"roles": []string{"TOURIST"},
	})

	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	claims, err := manager.ValidateAccessToken(signed)
	if err != nil {
		t.Fatalf("validate access token: %v", err)
	}

	if claims.EmailVerified {
		t.Fatal("a token without the claim must not count as verified")
	}
}

func TestServiceTokenCarriesAudienceAndIsNotAUserToken(t *testing.T) {
	manager := newManager(t, newKey(t))

	signed, err := manager.GenerateServiceToken("turismoapp-content")
	if err != nil {
		t.Fatal(err)
	}

	claims := &jwt.RegisteredClaims{}

	if _, err := jwt.ParseWithClaims(signed, claims, func(*jwt.Token) (any, error) {
		return manager.publicKey, nil
	}, jwt.WithAudience("turismoapp-content"), jwt.WithIssuer(testIssuer)); err != nil {
		t.Fatalf("parse service token: %v", err)
	}

	if claims.Subject != ServiceSubject {
		t.Errorf("subject = %q", claims.Subject)
	}

	if ttl := claims.ExpiresAt.Sub(claims.IssuedAt.Time); ttl > time.Minute {
		t.Errorf("service token lives too long: %s", ttl)
	}

	// Este servicio no lo acepta como access token de un usuario.
	if _, err := manager.ValidateAccessToken(signed); !errors.Is(err, application.ErrInvalidToken) {
		t.Errorf("a service token must not validate as an access token: %v", err)
	}

	if _, err := manager.GenerateServiceToken(""); err == nil {
		t.Error("an empty audience must be rejected")
	}
}
