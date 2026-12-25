// Package clientcert names where edge hands a verified peer TLS client
// certificate SHA-256 thumbprint (RFC 8705 Section 3) to later code, and
// provides strict parsing and constant-time comparison helpers. It imports
// only the standard library so edge links no Bifrost packages.
package clientcert

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net/url"
	"strings"
)

// Header carries the verified peer certificate SHA-256 thumbprint (base64url
// without padding) from edge to in-process pre-auth plugins. The x-bf- prefix
// ensures Bifrost drops it before forwarding to upstream providers even when
// no pre-auth consumer is enabled. edge unconditionally strips this header
// from inbound requests before admission.
const Header = "X-Bf-O2Router-Client-Cert-S256"

const (
	// base64url (unpadded) encoding of a 32-byte SHA-256 digest is 43 ASCII bytes.
	thumbprintLen = 43
	maxPEMBytes   = 64 << 10
)

type key struct{}

// Key is the context and fasthttp user-value key under which edge and jwtauth
// store the verified client certificate thumbprint.
var Key any = key{}

// From extracts a canonical RFC 8705 SHA-256 thumbprint stored under Key.
func From(v any) (string, bool) {
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	if _, valid := ParseThumbprint(s); !valid {
		return "", false
	}
	return s, true
}

// Thumbprint returns the RFC 8705 Section 3 x5t#S256 thumbprint (unpadded
// base64url of the SHA-256 digest of cert.Raw) or "" when cert is nil/empty.
func Thumbprint(cert *x509.Certificate) string {
	if cert == nil || len(cert.Raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ParseThumbprint validates a canonical RFC 8705 x5t#S256 thumbprint
// (43-character unpadded base64url encoding of a 32-byte SHA-256 digest) and
// returns its raw digest bytes. Non-canonical trailing base64 bits are rejected.
func ParseThumbprint(s string) ([sha256.Size]byte, bool) {
	var sum [sha256.Size]byte
	if len(s) != thumbprintLen {
		return sum, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(decoded) != sha256.Size {
		return sum, false
	}
	copy(sum[:], decoded)
	if base64.RawURLEncoding.EncodeToString(sum[:]) != s {
		return [sha256.Size]byte{}, false
	}
	return sum, true
}

// Equal reports whether a and b are valid RFC 8705 x5t#S256 thumbprints
// representing the same SHA-256 digest, compared in constant time.
func Equal(a, b string) bool {
	da, okA := ParseThumbprint(a)
	db, okB := ParseThumbprint(b)
	return okA && okB && subtle.ConstantTimeCompare(da[:], db[:]) == 1
}

// ParseThumbprintHeader parses a trusted-proxy thumbprint header value in
// either canonical RFC 8705 base64url-no-pad form or 64-character hex form
// (optionally colon-separated) and returns the canonical RFC 8705 thumbprint.
func ParseThumbprintHeader(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if _, ok := ParseThumbprint(s); ok {
		return s, true
	}
	return ParseHexThumbprint(s)
}

// ParseHexThumbprint parses a 32-byte SHA-256 digest encoded as 64 hex
// characters or 32 colon-separated hex byte pairs and returns its canonical
// RFC 8705 base64url-no-pad thumbprint.
func ParseHexThumbprint(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) == 95 && strings.Count(s, ":") == 31 {
		for i := 2; i < len(s); i += 3 {
			if s[i] != ':' {
				return "", false
			}
		}
		s = strings.ReplaceAll(s, ":", "")
	}
	if len(s) != sha256.Size*2 {
		return "", false
	}
	decoded, err := hex.DecodeString(s)
	if err != nil || len(decoded) != sha256.Size {
		return "", false
	}
	return base64.RawURLEncoding.EncodeToString(decoded), true
}

// ParsePEMLeafThumbprint parses a single X.509 certificate in PEM form (either
// raw PEM or URL-encoded PEM as emitted by nginx $ssl_client_escaped_cert) and
// returns its canonical RFC 8705 thumbprint. Trailing certificates or trailing
// non-whitespace data fail closed.
func ParsePEMLeafThumbprint(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxPEMBytes {
		return "", false
	}
	if strings.ContainsRune(s, '%') {
		unescaped, err := url.PathUnescape(s)
		if err != nil {
			return "", false
		}
		s = strings.TrimSpace(unescaped)
		if len(s) == 0 || len(s) > maxPEMBytes {
			return "", false
		}
	}
	if !strings.HasPrefix(s, "-----BEGIN CERTIFICATE-----") {
		return "", false
	}
	block, rest := pem.Decode([]byte(s))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return "", false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", false
	}
	return Thumbprint(cert), true
}

// ParseXFCC extracts the client certificate thumbprint from Envoy
// X-Forwarded-Client-Cert header lines using a fixed hop count from the right.
// If the selected element carries both Hash and Cert, both must parse cleanly
// and match in constant time. Duplicate Hash or Cert fields fail closed.
func ParseXFCC(lines [][]byte, hops int) (string, bool) {
	if hops <= 0 || len(lines) == 0 {
		return "", false
	}
	var elements []string
	for _, line := range lines {
		parts, ok := splitUnquoted(string(line), ',')
		if !ok {
			return "", false
		}
		for _, part := range parts {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				return "", false
			}
			elements = append(elements, trimmed)
		}
	}
	if len(elements) < hops {
		return "", false
	}
	return parseXFCCElement(elements[len(elements)-hops])
}

func parseXFCCElement(elem string) (string, bool) {
	fields, ok := splitUnquoted(elem, ';')
	if !ok {
		return "", false
	}
	var hashThumb, certThumb string
	var seenHash, seenCert bool
	for _, raw := range fields {
		field := strings.TrimSpace(raw)
		if field == "" {
			continue
		}
		key, val, ok := parseXFCCField(field)
		if !ok {
			return "", false
		}
		switch key {
		case "hash":
			t, valid := ParseHexThumbprint(val)
			if seenHash || !valid {
				return "", false
			}
			hashThumb, seenHash = t, true
		case "cert":
			t, valid := ParsePEMLeafThumbprint(val)
			if seenCert || !valid {
				return "", false
			}
			certThumb, seenCert = t, true
		}
	}
	if seenHash && seenCert {
		return hashThumb, Equal(hashThumb, certThumb)
	}
	if seenHash {
		return hashThumb, true
	}
	return certThumb, seenCert
}

func parseXFCCField(field string) (string, string, bool) {
	k, rawVal, hasEq := strings.Cut(field, "=")
	if !hasEq {
		return "", "", false
	}
	val, valid := unquoteXFCC(strings.TrimSpace(rawVal))
	if !valid {
		return "", "", false
	}
	return strings.ToLower(strings.TrimSpace(k)), val, true
}

func splitUnquoted(s string, sep byte) ([]string, bool) {
	var parts []string
	start, inQuote, escaped := 0, false, false
	for i := range len(s) {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case sep:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	if inQuote || escaped {
		return nil, false
	}
	return append(parts, s[start:]), true
}

func unquoteXFCC(s string) (string, bool) {
	if s == "" {
		return "", true
	}
	if s[0] != '"' {
		return s, !strings.ContainsRune(s, '"')
	}
	if len(s) < 2 || s[len(s)-1] != '"' {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(s) - 2)
	escaped := false
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		if escaped {
			b.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			return "", false
		}
		b.WriteByte(c)
	}
	return b.String(), !escaped
}
