package jwtauth

import (
	"fmt"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/clientcert"
	"github.com/ahmedabdou14/o2router/internal/oidcutil"
)

const (
	// MTLSBindingOff disables RFC 8705 cnf["x5t#S256"] verification (default).
	MTLSBindingOff = "off"
	// MTLSBindingOptional enforces cnf["x5t#S256"] whenever present on a token
	// and allows tokens that do not carry x5t#S256.
	MTLSBindingOptional = "optional"
	// MTLSBindingRequired requires every verified token to carry a valid
	// cnf["x5t#S256"] claim matching the peer TLS client certificate thumbprint.
	MTLSBindingRequired = "required"
)

func normalizeMTLSBinding(raw, fallback string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		if fallback != "" {
			return fallback, nil
		}
		return MTLSBindingOff, nil
	}
	switch mode {
	case MTLSBindingOff, MTLSBindingOptional, MTLSBindingRequired:
		return mode, nil
	default:
		return "", fmt.Errorf("jwtauth: unknown mtls_binding %q (want %q, %q, or %q)",
			raw, MTLSBindingOff, MTLSBindingOptional, MTLSBindingRequired)
	}
}

// extractAndBlankClientCert retrieves the edge-verified peer certificate
// thumbprint from ctx or clientcert.Header and always blanks every casing of
// clientcert.Header in req.Headers so it cannot leak downstream.
func extractAndBlankClientCert(ctx *schemas.BifrostContext, req *schemas.HTTPRequest) (string, bool) {
	headerThumb, headerSeen, headerConflict := takeClientCertHeader(req)
	var ctxThumb string
	var ctxOK bool
	if ctx != nil {
		ctxThumb, ctxOK = clientcert.From(ctx.Value(clientcert.Key))
	}
	if headerConflict {
		return "", false
	}
	return resolveClientCertThumbprint(ctx, ctxThumb, ctxOK, headerThumb, headerSeen)
}

func takeClientCertHeader(req *schemas.HTTPRequest) (thumb string, seen, conflict bool) {
	if req == nil {
		return "", false, false
	}
	for k, v := range req.Headers {
		if !strings.EqualFold(k, clientcert.Header) {
			continue
		}
		req.Headers[k] = ""
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			continue
		}
		if seen && trimmed != thumb {
			conflict = true
			continue
		}
		seen = true
		thumb = trimmed
	}
	return thumb, seen, conflict
}

func resolveClientCertThumbprint(ctx *schemas.BifrostContext, ctxThumb string, ctxOK bool, headerThumb string, headerSeen bool) (string, bool) {
	headerOK := false
	if headerSeen {
		_, headerOK = clientcert.ParseThumbprint(headerThumb)
	}
	switch {
	case ctxOK && headerSeen:
		if !headerOK || !clientcert.Equal(ctxThumb, headerThumb) {
			return "", false
		}
		return ctxThumb, true
	case ctxOK:
		return ctxThumb, true
	case headerOK:
		if ctx != nil {
			ctx.SetValue(clientcert.Key, headerThumb)
		}
		return headerThumb, true
	default:
		return "", false
	}
}

// verifyMTLSBinding enforces RFC 8705 Section 3 cnf["x5t#S256"] sender
// constraining using constant-time digest comparison. The returned reason is
// a bounded static enum safe for logging.
func verifyMTLSBinding(mode string, claims oidcutil.Claims, peerThumb string, peerOK bool) (reason string, ok bool) {
	if mode == MTLSBindingOff {
		return "", true
	}

	rawCnf, hasCnf := claims.Raw["cnf"]
	if !hasCnf {
		if mode == MTLSBindingRequired {
			return "missing_cnf", false
		}
		return "", true
	}
	cnfMap, isObj := rawCnf.(map[string]any)
	if !isObj {
		return "malformed_cnf", false
	}

	rawThumb, hasThumb := cnfMap["x5t#S256"]
	if !hasThumb {
		if mode == MTLSBindingRequired {
			return "missing_x5t_s256", false
		}
		return "", true
	}
	claimThumb, isStr := rawThumb.(string)
	if !isStr {
		return "malformed_x5t_s256", false
	}
	if _, valid := clientcert.ParseThumbprint(claimThumb); !valid {
		return "malformed_x5t_s256", false
	}

	if !peerOK {
		return "missing_client_cert", false
	}
	if !clientcert.Equal(claimThumb, peerThumb) {
		return "thumbprint_mismatch", false
	}
	return "", true
}
