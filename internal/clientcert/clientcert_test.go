package clientcert_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/internal/clientcert"
)

func makeTestCert(t *testing.T, cn string) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, pemBytes
}

func TestThumbprintAndEqual(t *testing.T) {
	t.Parallel()
	certA, _ := makeTestCert(t, "alice")
	certB, _ := makeTestCert(t, "bob")

	sumA := sha256.Sum256(certA.Raw)
	wantA := base64.RawURLEncoding.EncodeToString(sumA[:])

	gotA := clientcert.Thumbprint(certA)
	if gotA != wantA {
		t.Fatalf("Thumbprint() = %q, want %q", gotA, wantA)
	}
	if clientcert.Thumbprint(nil) != "" {
		t.Fatal("Thumbprint(nil) must be empty")
	}

	if !clientcert.Equal(gotA, wantA) {
		t.Fatal("Equal should match identical thumbprints")
	}
	if clientcert.Equal(gotA, clientcert.Thumbprint(certB)) {
		t.Fatal("Equal must reject distinct thumbprints")
	}

	// Non-canonical trailing bit in base64url (43rd char encodes 2 data bits + 4 zero bits).
	// Flipping the lowest bit of the 43rd char keeps raw decoding valid in some decoders
	// unless canonical re-encoding is enforced.
	last := gotA[len(gotA)-1]
	const b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	idx := strings.IndexByte(b64Alphabet, last)
	nonCanonical := gotA[:len(gotA)-1] + string(b64Alphabet[idx^1])
	if _, ok := clientcert.ParseThumbprint(nonCanonical); ok {
		t.Fatalf("ParseThumbprint accepted non-canonical trailing bits: %q", nonCanonical)
	}
	if clientcert.Equal(gotA, nonCanonical) {
		t.Fatal("Equal must reject non-canonical base64url thumbprint")
	}
	if _, ok := clientcert.ParseThumbprint(gotA + "="); ok {
		t.Fatal("ParseThumbprint must reject padded base64url")
	}
	if _, ok := clientcert.From("not-a-thumbprint"); ok {
		t.Fatal("From must reject invalid thumbprints")
	}
	if v, ok := clientcert.From(gotA); !ok || v != gotA {
		t.Fatalf("From(%q) = (%q, %v), want (%q, true)", gotA, v, ok, gotA)
	}
}

func TestParseThumbprintHeaderAndPEM(t *testing.T) {
	t.Parallel()
	cert, pemBytes := makeTestCert(t, "svc")
	sum := sha256.Sum256(cert.Raw)
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	hexRaw := hex.EncodeToString(sum[:])

	var colonParts []string
	for i := 0; i < len(hexRaw); i += 2 {
		colonParts = append(colonParts, strings.ToUpper(hexRaw[i:i+2]))
	}
	hexColon := strings.Join(colonParts, ":")

	cases := []struct {
		name string
		raw  string
		ok   bool
	}{
		{name: "base64url", raw: want, ok: true},
		{name: "hex_lower", raw: hexRaw, ok: true},
		{name: "hex_colon_upper", raw: hexColon, ok: true},
		{name: "padded_base64", raw: want + "=", ok: false},
		{name: "short_hex", raw: hexRaw[:62], ok: false},
		{name: "garbage", raw: "invalid", ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := clientcert.ParseThumbprintHeader(tc.raw)
			if ok != tc.ok {
				t.Fatalf("ParseThumbprintHeader(%q) ok = %v, want %v", tc.raw, ok, tc.ok)
			}
			if ok && got != want {
				t.Fatalf("ParseThumbprintHeader(%q) = %q, want %q", tc.raw, got, want)
			}
		})
	}

	if got, ok := clientcert.ParsePEMLeafThumbprint(string(pemBytes)); !ok || got != want {
		t.Fatalf("ParsePEMLeafThumbprint(raw) = (%q, %v), want (%q, true)", got, ok, want)
	}
	escaped := url.PathEscape(string(pemBytes))
	if got, ok := clientcert.ParsePEMLeafThumbprint(escaped); !ok || got != want {
		t.Fatalf("ParsePEMLeafThumbprint(escaped) = (%q, %v), want (%q, true)", got, ok, want)
	}
	// Unescaped '+' inside a percent-escaped PEM must still decode cleanly.
	newlineEscaped := strings.ReplaceAll(string(pemBytes), "\n", "%0A")
	if got, ok := clientcert.ParsePEMLeafThumbprint(newlineEscaped); !ok || got != want {
		t.Fatalf("ParsePEMLeafThumbprint(newlineEscaped) = (%q, %v), want (%q, true)", got, ok, want)
	}
	// Multiple concatenated PEM certificates must be rejected.
	if _, ok := clientcert.ParsePEMLeafThumbprint(string(pemBytes) + string(pemBytes)); ok {
		t.Fatal("ParsePEMLeafThumbprint must reject multiple certificates")
	}
	// Leading non-PEM data must be rejected.
	if _, ok := clientcert.ParsePEMLeafThumbprint("junk\n" + string(pemBytes)); ok {
		t.Fatal("ParsePEMLeafThumbprint must reject leading non-PEM data")
	}
	// Non-CERTIFICATE PEM block must be rejected.
	wrongBlock := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: cert.Raw})
	if _, ok := clientcert.ParsePEMLeafThumbprint(string(wrongBlock)); ok {
		t.Fatal("ParsePEMLeafThumbprint must reject non-CERTIFICATE PEM block")
	}
}

func TestParseXFCC(t *testing.T) {
	t.Parallel()
	certA, pemA := makeTestCert(t, "alice")
	certB, pemB := makeTestCert(t, "bob")

	sumA := sha256.Sum256(certA.Raw)
	thumbA := base64.RawURLEncoding.EncodeToString(sumA[:])
	hexA := hex.EncodeToString(sumA[:])

	sumB := sha256.Sum256(certB.Raw)
	thumbB := base64.RawURLEncoding.EncodeToString(sumB[:])
	hexB := hex.EncodeToString(sumB[:])

	escapedA := url.PathEscape(string(pemA))
	escapedB := url.PathEscape(string(pemB))

	cases := []struct {
		name  string
		lines [][]byte
		hops  int
		want  string
		ok    bool
	}{
		{
			name:  "single_hash",
			lines: [][]byte{[]byte(`By=spiffe://cluster.local/ns/default/sa/gw;Hash=` + hexA + `;Subject="CN=alice,O=Acme;OU=Eng"`)},
			hops:  1,
			want:  thumbA,
			ok:    true,
		},
		{
			name:  "single_cert_only",
			lines: [][]byte{[]byte(`Cert="` + escapedA + `";Subject="CN=alice,O=Acme"`)},
			hops:  1,
			want:  thumbA,
			ok:    true,
		},
		{
			name:  "matching_hash_and_cert",
			lines: [][]byte{[]byte(`Hash=` + hexA + `;Cert="` + escapedA + `"`)},
			hops:  1,
			want:  thumbA,
			ok:    true,
		},
		{
			name:  "mismatched_hash_and_cert_fails_closed",
			lines: [][]byte{[]byte(`Hash=` + hexA + `;Cert="` + escapedB + `"`)},
			hops:  1,
			ok:    false,
		},
		{
			name:  "duplicate_hash_fails_closed",
			lines: [][]byte{[]byte(`Hash=` + hexA + `;Hash=` + hexB)},
			hops:  1,
			ok:    false,
		},
		{
			name:  "fixed_hop_ignores_spoofed_left_element",
			lines: [][]byte{[]byte(`Hash=` + hexB + `, By=spiffe://gw;Hash=` + hexA + `;Subject="CN=a,O=b"`)},
			hops:  1,
			want:  thumbA,
			ok:    true,
		},
		{
			name:  "two_hops_across_lines",
			lines: [][]byte{[]byte(`Hash=` + hexB), []byte(`Hash=` + hexA)},
			hops:  2,
			want:  thumbB,
			ok:    true,
		},
		{
			name:  "too_few_hops_fails_closed",
			lines: [][]byte{[]byte(`Hash=` + hexA)},
			hops:  2,
			ok:    false,
		},
		{
			name:  "unterminated_quote_fails_closed",
			lines: [][]byte{[]byte(`Hash=` + hexA + `;Subject="CN=alice`)},
			hops:  1,
			ok:    false,
		},
		{
			name:  "missing_hash_and_cert",
			lines: [][]byte{[]byte(`By=spiffe://gw;URI=spiffe://caller`)},
			hops:  1,
			ok:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := clientcert.ParseXFCC(tc.lines, tc.hops)
			if ok != tc.ok {
				t.Fatalf("ParseXFCC() ok = %v, want %v (got=%q)", ok, tc.ok, got)
			}
			if ok && got != tc.want {
				t.Fatalf("ParseXFCC() = %q, want %q", got, tc.want)
			}
		})
	}
}
