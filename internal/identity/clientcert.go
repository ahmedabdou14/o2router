package identity

import (
	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/clientcert"
)

// ClientCertThumbprint returns the verified peer TLS client certificate
// SHA-256 thumbprint (RFC 8705 base64url without padding) resolved by edge
// or propagated by jwtauth. It returns false when no verified client
// certificate thumbprint is attached to ctx.
func ClientCertThumbprint(ctx *schemas.BifrostContext) (string, bool) {
	if ctx == nil {
		return "", false
	}
	return clientcert.From(ctx.Value(clientcert.Key))
}
