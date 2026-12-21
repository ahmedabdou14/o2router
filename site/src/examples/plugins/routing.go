package recipes

import (
	"time"

	"github.com/ahmedabdou14/o2router/plugins/routing"
)

// RoutingSettings is the plugins.routing section of o2router.yaml.
func RoutingSettings() routing.Config {
	return routing.Config{
		Enabled:                    true,
		MaxChain:                   3,
		FirstTokenTimeout:          5 * time.Second,
		ZeroDataRetentionProviders: []string{"anthropic", "bedrock"},
		CircuitBreaker: routing.BreakerConfig{
			FailureThreshold: 5,
			Cooldown:         30 * time.Second,
		},
		Presets: map[string]routing.Preset{
			"fast": {
				Models:   []string{"openai/gpt-4o-mini", "anthropic/claude-3-5-haiku"},
				Provider: &routing.ProviderPrefs{Sort: "latency"},
			},
		},
	}
}
