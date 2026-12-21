package identity

import (
	"net/netip"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/clientip"
)

// ClientIP returns the client address edge resolved for the request. It is false
// when edge could not determine the address (for example a trusted proxy sent no
// X-Forwarded-For entry for the configured hop).
func ClientIP(ctx *schemas.BifrostContext) (netip.Addr, bool) {
	if ctx == nil {
		return netip.Addr{}, false
	}
	return clientip.From(ctx.Value(clientip.Key))
}
