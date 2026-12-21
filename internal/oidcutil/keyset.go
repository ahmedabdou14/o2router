package oidcutil

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// maxJWKSBytes bounds a JWKS response or file so a hostile IdP cannot exhaust memory.
const maxJWKSBytes = 1 << 20

// signingAlgs mirrors the asymmetric algorithms go-oidc accepts. Symmetric and
// "none" algorithms are never valid for a JWKS-verified token.
var signingAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.EdDSA,
}

var (
	errUnknownKID = errors.New("oidcutil: no JWKS key matches the token kid")
	errCooldown   = errors.New("oidcutil: unknown kid reload is cooling down")
)

// keySet is an oidc.KeySet whose keys are replaced wholesale on every
// successful fetch, so keys the IdP has removed stop verifying at once.
// Fetches are serialized through fetchSlot so concurrent callers coalesce
// and an older response never overwrites a newer one.
type keySet struct {
	uri      string // empty for a static JWKS, which never refreshes
	client   *http.Client
	cooldown time.Duration
	saved    func(jose.JSONWebKeySet) // runs after each successful fetch; may be nil

	mu   sync.RWMutex
	keys []jose.JSONWebKey
	gen  uint64

	fetchSlot           chan struct{}
	lastUnknownKIDFetch time.Time // guarded by fetchSlot
}

func newKeySet(uri string, client *http.Client, cooldown time.Duration) *keySet {
	return &keySet{uri: uri, client: client, cooldown: cooldown, fetchSlot: make(chan struct{}, 1)}
}

func (s *keySet) set(keys []jose.JSONWebKey) {
	s.mu.Lock()
	s.keys = keys
	s.gen++
	s.mu.Unlock()
}

func (s *keySet) snapshot() ([]jose.JSONWebKey, uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keys, s.gen
}

// VerifySignature implements oidc.KeySet. A token whose kid is unknown triggers
// at most one JWKS reload per cooldown; if the key is still missing it fails closed.
func (s *keySet) VerifySignature(ctx context.Context, rawJWT string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(rawJWT, signingAlgs)
	if err != nil {
		return nil, fmt.Errorf("oidcutil: malformed jwt: %w", err)
	}
	kid := jws.Signatures[0].Header.KeyID

	keys, gen := s.snapshot()
	if payload, found, err := verifyWith(jws, keys, kid); found {
		return payload, err
	}
	if s.uri == "" {
		return nil, errUnknownKID
	}
	if err := s.reloadForUnknownKID(ctx, gen); err != nil {
		return nil, fmt.Errorf("%w: %w", errUnknownKID, err)
	}
	keys, _ = s.snapshot()
	if payload, found, err := verifyWith(jws, keys, kid); found {
		return payload, err
	}
	return nil, errUnknownKID
}

// verifyWith reports found=false only when no key could have signed the token,
// which is the one case worth a JWKS reload.
func verifyWith(jws *jose.JSONWebSignature, keys []jose.JSONWebKey, kid string) (payload []byte, found bool, err error) {
	alg := jws.Signatures[0].Header.Algorithm
	for _, k := range keys {
		if kid != "" && k.KeyID != kid {
			continue
		}
		found = true
		// RFC 8725 section 3.1: a key that names an algorithm is used only with it.
		if k.Algorithm != "" && k.Algorithm != alg {
			continue
		}
		if payload, err := jws.Verify(k); err == nil {
			return payload, true, nil
		}
	}
	if found {
		return nil, true, errors.New("oidcutil: jwt signature does not match the JWKS key")
	}
	return nil, false, nil
}

func (s *keySet) reloadForUnknownKID(ctx context.Context, seenGen uint64) error {
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()
	if _, gen := s.snapshot(); gen != seenGen {
		return nil // another caller refreshed while this one waited
	}
	now := time.Now()
	if !s.lastUnknownKIDFetch.IsZero() && now.Sub(s.lastUnknownKIDFetch) < s.cooldown {
		return errCooldown
	}
	s.lastUnknownKIDFetch = now
	return s.fetchLocked(ctx)
}

// refresh fetches the JWKS and replaces the active keys. On error the last
// known good keys stay active.
func (s *keySet) refresh(ctx context.Context) error {
	if err := s.acquire(ctx); err != nil {
		return err
	}
	defer s.release()
	return s.fetchLocked(ctx)
}

func (s *keySet) acquire(ctx context.Context) error {
	select {
	case s.fetchSlot <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *keySet) release() { <-s.fetchSlot }

func (s *keySet) fetchLocked(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.uri, nil)
	if err != nil {
		return fmt.Errorf("oidcutil: jwks request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	// A CDN in front of the IdP must not answer an unknown kid with the old set.
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("oidcutil: fetch jwks: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oidcutil: fetch jwks: unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return fmt.Errorf("oidcutil: read jwks: %w", err)
	}
	if len(body) > maxJWKSBytes {
		return errors.New("oidcutil: jwks response too large")
	}
	set, err := parseJWKS(body)
	if err != nil {
		return err
	}
	s.set(set.Keys)
	if s.saved != nil {
		s.saved(set)
	}
	return nil
}

// parseJWKS keeps only valid public signing keys and rejects an empty result
// so a broken IdP response cannot wipe the active key set. A key that does not
// parse or is not for verifying is skipped, as RFC 7517 section 5 asks, so one
// key of a type go-jose lacks does not hide the rest of the set.
func parseJWKS(data []byte) (jose.JSONWebKeySet, error) {
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return jose.JSONWebKeySet{}, fmt.Errorf("oidcutil: decode jwks: %w", err)
	}
	keys := make([]jose.JSONWebKey, 0, len(raw.Keys))
	for _, r := range raw.Keys {
		var k jose.JSONWebKey
		var ops struct {
			KeyOps []string `json:"key_ops"`
		}
		if k.UnmarshalJSON(r) != nil || json.Unmarshal(r, &ops) != nil ||
			(ops.KeyOps != nil && !slices.Contains(ops.KeyOps, "verify")) {
			continue
		}
		keys = append(keys, k)
	}
	return usableKeys(keys)
}

func usableKeys(in []jose.JSONWebKey) (jose.JSONWebKeySet, error) {
	out := make([]jose.JSONWebKey, 0, len(in))
	for _, k := range in {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if k.Algorithm != "" && !slices.Contains(signingAlgs, jose.SignatureAlgorithm(k.Algorithm)) {
			continue
		}
		pub := k.Public()
		if !pub.Valid() {
			continue
		}
		out = append(out, pub)
	}
	if len(out) == 0 {
		return jose.JSONWebKeySet{}, errors.New("oidcutil: jwks has no usable signing keys")
	}
	return jose.JSONWebKeySet{Keys: out}, nil
}

func readJWKSFile(path string) (jose.JSONWebKeySet, error) {
	data, err := readBounded(path)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	return parseJWKS(data)
}

// cacheFile is the persisted last known good JWKS plus the discovery metadata
// needed to keep refreshing and to log out while the IdP is unreachable.
type cacheFile struct {
	Issuer   string             `json:"issuer"`
	Metadata metadata           `json:"metadata"`
	JWKS     jose.JSONWebKeySet `json:"jwks"`
}

func writeCache(path string, c cacheFile) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readCache(path, issuer string) (cacheFile, error) {
	data, err := readBounded(path)
	if err != nil {
		return cacheFile{}, err
	}
	var c cacheFile
	if err := json.Unmarshal(data, &c); err != nil {
		return cacheFile{}, fmt.Errorf("oidcutil: decode jwks cache: %w", err)
	}
	if c.Issuer != issuer {
		return cacheFile{}, fmt.Errorf("oidcutil: jwks cache is for issuer %q", c.Issuer)
	}
	if err := checkURL("jwks_uri", c.Metadata.JWKSURI); err != nil {
		return cacheFile{}, err
	}
	if c.JWKS, err = usableKeys(c.JWKS.Keys); err != nil {
		return cacheFile{}, err
	}
	return c, nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // operator-configured path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxJWKSBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxJWKSBytes {
		return nil, fmt.Errorf("oidcutil: %s is too large", path)
	}
	return data, nil
}
