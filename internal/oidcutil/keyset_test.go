package oidcutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

// IdPs publish keys of types O2 Router cannot use next to their signing key. RFC
// 7517 section 5 says to ignore such a key, not the whole set.
func TestParseJWKSSkipsKeysOfUnsupportedTypes(t *testing.T) {
	t.Parallel()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good, err := json.Marshal(jose.JSONWebKey{Key: &ec.PublicKey, KeyID: "good", Algorithm: "ES256", Use: "sig"})
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	b64 := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	coord := b64(make([]byte, 32))
	for name, foreign := range map[string]string{
		"secp256k1": `{"kty":"EC","crv":"secp256k1","kid":"k1","x":"` + coord + `","y":"` + coord + `"}`,
		"Ed448":     `{"kty":"OKP","crv":"Ed448","kid":"ed448","x":"` + b64(make([]byte, 57)) + `"}`,
		"ML-DSA":    `{"kty":"AKP","alg":"ML-DSA-44","kid":"pq","pub":"` + b64(pq.PublicKey().Bytes()) + `"}`,
	} {
		set, err := parseJWKS([]byte(`{"keys":[` + foreign + `,` + string(good) + `]}`))
		if err != nil || len(set.Keys) != 1 || set.Keys[0].KeyID != "good" {
			t.Errorf("%s: keys %v, error %v; want only the ES256 key", name, set.Keys, err)
		}
	}
}

// The vectors check the path every token takes: JWKS filtering, the asymmetric
// algorithm allowlist, compact-only parsing, and key to algorithm binding.
func TestWycheproofJWS(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/wycheproof/json_web_signature_test.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		TestGroups []struct {
			Public  json.RawMessage `json:"public"`
			Private json.RawMessage `json:"private"`
			Tests   []struct {
				TcID    int    `json:"tcId"`
				Comment string `json:"comment"`
				JWS     string `json:"jws"`
				Result  string `json:"result"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	for _, g := range file.TestGroups {
		ks := newKeySet("", nil, 0)
		symmetric := g.Public == nil
		if symmetric {
			// Load the shared secret anyway, so only the algorithm allowlist
			// stands between an HMAC token and acceptance.
			var k jose.JSONWebKey
			if err := k.UnmarshalJSON(g.Private); err != nil {
				t.Fatal(err)
			}
			ks.set([]jose.JSONWebKey{k})
		} else if set, err := parseJWKS([]byte(`{"keys":[` + string(g.Public) + `]}`)); err == nil {
			ks.set(set.Keys)
		}
		for _, tc := range g.Tests {
			_, err := ks.VerifySignature(t.Context(), tc.JWS)
			if want := tc.Result == "valid" && !symmetric; (err == nil) != want {
				t.Errorf("tcId %d %s: accepted %v, want %v (error %v)", tc.TcID, tc.Comment, err == nil, want, err)
			}
		}
	}
}
