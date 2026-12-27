package recipes

import (
	"time"

	"github.com/ahmedabdou14/o2router/plugins/websearch"
)

// WebSearchSettings is the plugins.websearch section of o2router.yaml.
func WebSearchSettings() websearch.Config {
	return websearch.Config{
		Enabled:        true,
		Mode:           websearch.ModeNativeWithFallback,
		DefaultChain:   []string{"brave", "searxng"},
		AllowedDomains: []string{"docs.example.com", "status.example.com"},
		SearchProviders: map[string]websearch.ProviderConfig{
			"brave": { //nolint:gosec // APIKey is an environment reference.
				Type:    "brave",
				APIKey:  "env.O2ROUTER_BRAVE_SEARCH_KEY",
				Timeout: 8 * time.Second,
			},
			"searxng": {
				Type:           "searxng",
				URL:            "https://search.internal.example/search",
				VPCSafe:        true,
				RequirePrivate: true,
				Timeout:        8 * time.Second,
			},
		},
	}
}
