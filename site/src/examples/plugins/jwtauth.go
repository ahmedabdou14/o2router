package recipes

import (
	"time"

	"github.com/ahmedabdou14/o2router/plugins/jwtauth"
)

// JWTAuthSettings requires a JWT from one OIDC issuer and maps the caller's
// groups claim to a virtual key read from the environment.
func JWTAuthSettings() jwtauth.Config {
	return jwtauth.Config{
		Enabled:     true,
		RequireAuth: true,
		Issuers: []jwtauth.IssuerMapping{{
			Issuer:           "https://login.example.com",
			Audience:         "o2router-gateway",
			AllowedAlgs:      []string{"RS256"},
			MaxTokenLifetime: time.Hour,
			ClaimToVKClaim:   "groups",
			ClaimToVK: map[string]string{
				"ml-platform":  "env.O2ROUTER_EXAMPLE_VK_PLATFORM",
				"data-science": "env.O2ROUTER_EXAMPLE_VK_RESEARCH",
			},
		}},
	}
}
