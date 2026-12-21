package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type cookieCipher struct {
	session, flow, ticket cipher.AEAD
}

func newCookieCipher(rawKey string) (*cookieCipher, error) {
	if len(rawKey) < 16 {
		return nil, errors.New("auth: cookie_secret must be at least 16 characters")
	}
	session, err := cookieAEAD("o2router:bff:session:", rawKey)
	if err != nil {
		return nil, err
	}
	flow, err := cookieAEAD("o2router:bff:flow:", rawKey)
	if err != nil {
		return nil, err
	}
	ticket, err := cookieAEAD("o2router:bff:ws-ticket:", rawKey)
	if err != nil {
		return nil, err
	}
	return &cookieCipher{session: session, flow: flow, ticket: ticket}, nil
}

func cookieAEAD(purpose, rawKey string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, []byte(rawKey), nil, purpose, 32)
	if err != nil {
		return nil, fmt.Errorf("auth: hkdf: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("auth: aes cipher: %w", err)
	}
	// FIPS 140-only mode refuses GCM with caller-chosen nonces.
	return cipher.NewGCMWithRandomNonce(block)
}

func (c *cookieCipher) sealSession(v sessionPayload) (string, error) {
	return sealWith(c.session, v)
}

func (c *cookieCipher) openSession(token string, dst *sessionPayload) error {
	return openWith(c.session, token, dst)
}

func (c *cookieCipher) sealFlow(v oidcFlowPayload) (string, error) {
	return sealWith(c.flow, v)
}

func (c *cookieCipher) openFlow(token string, dst *oidcFlowPayload) error {
	return openWith(c.flow, token, dst)
}

func sealWith(aead cipher.AEAD, v any) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("auth: marshal cookie: %w", err)
	}
	sealed := aead.Seal(nil, nil, plain, nil) //nolint:gosec // G407: NewGCMWithRandomNonce makes the nonce and needs nil here
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openWith(aead cipher.AEAD, token string, dst any) error {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return errors.New("auth: invalid cookie encoding")
	}
	plain, err := aead.Open(nil, nil, raw, nil)
	if err != nil {
		return errors.New("auth: invalid or tampered cookie")
	}
	if json.Unmarshal(plain, dst) != nil {
		return errors.New("auth: invalid cookie payload")
	}
	return nil
}

// randomToken returns 256 random bits, URL-safe.
func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}

type sessionPayload struct {
	Subject   string    `json:"sub"`
	Email     string    `json:"email,omitempty"`
	Roles     []string  `json:"roles"`
	ExpiresAt time.Time `json:"exp"`
}

type oidcFlowPayload struct {
	State     string    `json:"state"`
	Nonce     string    `json:"nonce"`
	Verifier  string    `json:"verifier"`
	Goto      string    `json:"goto"`
	ExpiresAt time.Time `json:"exp"`
}
