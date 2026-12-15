package security

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/AlexCream/go-identity-service/internal/auth/application"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Claims es el payload del access token. Solo esta capa depende de golang-jwt.
//
// Los roles viajan dentro del token para que otros servicios puedan autorizar sin
// consultar a este: un cambio de rol o una suspension surte efecto en ellos cuando
// el token expira (maximo accessTokenTTL).
//
// email_verified indica si el correo estaba verificado al emitir el token; si el
// usuario lo verifica despues, el token nuevo (al renovar la sesion) ya lo refleja.
type Claims struct {
	Roles         []string `json:"roles"`
	EmailVerified bool     `json:"email_verified"`

	jwt.RegisteredClaims
}

// JWTManager firma los access tokens con Ed25519 (EdDSA). La clave publica se
// publica en el endpoint JWKS para que otros servicios verifiquen los tokens sin
// poder emitirlos.
type JWTManager struct {
	privateKey     ed25519.PrivateKey
	publicKey      ed25519.PublicKey
	keyID          string
	issuer         string
	accessTokenTTL time.Duration
}

var _ application.TokenManager = (*JWTManager)(nil)

func NewJWTManager(
	privateKey ed25519.PrivateKey,
	issuer string,
	accessTokenTTL time.Duration,
) (*JWTManager, error) {

	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("JWT private key must be an Ed25519 key")
	}

	if issuer == "" {
		return nil, errors.New("JWT issuer is required")
	}

	if accessTokenTTL <= 0 {
		return nil, errors.New(
			"JWT access token TTL must be greater than zero",
		)
	}

	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("invalid Ed25519 public key")
	}

	return &JWTManager{
		privateKey:     privateKey,
		publicKey:      publicKey,
		keyID:          keyThumbprint(publicKey),
		issuer:         issuer,
		accessTokenTTL: accessTokenTTL,
	}, nil
}

// keyThumbprint calcula el identificador de la clave (RFC 7638) a partir de la
// clave publica, de modo que no hay que configurarlo ni puede desincronizarse.
func keyThumbprint(publicKey ed25519.PublicKey) string {
	// RFC 7638: miembros requeridos en orden lexicografico, sin espacios.
	canonical := fmt.Sprintf(
		`{"crv":"Ed25519","kty":"OKP","x":"%s"}`,
		base64.RawURLEncoding.EncodeToString(publicKey),
	)

	sum := sha256.Sum256([]byte(canonical))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// KeyID devuelve el "kid" con el que se firman los tokens.
func (m *JWTManager) KeyID() string {
	return m.keyID
}

func (m *JWTManager) GenerateAccessToken(
	userID uuid.UUID,
	roles []string,
	emailVerified bool,
	sessionID uuid.UUID,
) (*application.GeneratedAccessToken, error) {

	now := time.Now()
	expiresAt := now.Add(m.accessTokenTTL)

	if roles == nil {
		roles = []string{}
	}

	claims := Claims{
		Roles:         roles,
		EmailVerified: emailVerified,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID.String(),
			Issuer:    m.issuer,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			ID:        sessionID.String(),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = m.keyID

	signedToken, err := token.SignedString(m.privateKey)
	if err != nil {
		return nil, fmt.Errorf("sign access token: %w", err)
	}

	return &application.GeneratedAccessToken{
		Value:     signedToken,
		ExpiresAt: expiresAt,
	}, nil
}

// ServiceSubject es el "sub" de los tokens con los que este servicio llama a otros. No es
// un UUID, asi que ningun servicio lo acepta como token de usuario.
const ServiceSubject = "service:identity"

// serviceTokenTTL es la vida de un token de servicio: se emite uno por llamada.
const serviceTokenTTL = time.Minute

// GenerateServiceToken firma un token corto para llamar a otro servicio. Lleva el emisor
// de siempre, el "aud" del destino y ningun rol.
func (m *JWTManager) GenerateServiceToken(audience string) (string, error) {
	if audience == "" {
		return "", errors.New("service token audience is required")
	}

	now := time.Now()

	claims := jwt.RegisteredClaims{
		Subject:   ServiceSubject,
		Audience:  jwt.ClaimStrings{audience},
		Issuer:    m.issuer,
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(serviceTokenTTL)),
		ID:        uuid.NewString(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = m.keyID

	signed, err := token.SignedString(m.privateKey)
	if err != nil {
		return "", fmt.Errorf("sign service token: %w", err)
	}

	return signed, nil
}

func (m *JWTManager) ValidateAccessToken(
	tokenString string,
) (*application.AccessTokenClaims, error) {

	claims := &Claims{}

	token, err := jwt.ParseWithClaims(
		tokenString,
		claims,

		func(token *jwt.Token) (any, error) {
			// Solo EdDSA: rechaza "none" y HS256 (confusion de algoritmo).
			if token.Method != jwt.SigningMethodEdDSA {
				return nil, application.ErrInvalidToken
			}

			return m.publicKey, nil
		},

		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithIssuer(m.issuer),
		jwt.WithExpirationRequired(),
	)

	if err != nil || !token.Valid {
		return nil, application.ErrInvalidToken
	}

	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		return nil, application.ErrInvalidToken
	}

	roles := claims.Roles
	if roles == nil {
		roles = []string{}
	}

	return &application.AccessTokenClaims{
		UserID:        userID,
		Roles:         roles,
		EmailVerified: claims.EmailVerified,
		TokenID:       claims.ID,
		ExpiresAt:     claims.ExpiresAt.Time,
	}, nil
}

// ---- JWKS (RFC 7517) ----

type jwk struct {
	KeyType   string `json:"kty"`
	Curve     string `json:"crv"`
	X         string `json:"x"`
	KeyID     string `json:"kid"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
}

type jwks struct {
	Keys []jwk `json:"keys"`
}

// JWKS devuelve el conjunto de claves publicas en formato JSON.
func (m *JWTManager) JWKS() ([]byte, error) {
	return json.Marshal(jwks{
		Keys: []jwk{{
			KeyType:   "OKP",
			Curve:     "Ed25519",
			X:         base64.RawURLEncoding.EncodeToString(m.publicKey),
			KeyID:     m.keyID,
			Use:       "sig",
			Algorithm: "EdDSA",
		}},
	})
}
