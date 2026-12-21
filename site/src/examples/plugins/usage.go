package recipes

import (
	"time"

	"github.com/ahmedabdou14/o2router/plugins/usage"
)

// UsageSettings is the plugins.usage section of o2router.yaml.
func UsageSettings() usage.Config {
	return usage.Config{
		Enabled:    true,
		FlushEvery: 500 * time.Millisecond,
		BatchSize:  100,
		Sinks: []usage.SinkConfig{
			{ //nolint:gosec // Token is an environment reference.
				Name:  "billing",
				Type:  "cloudevents",
				URL:   "https://metering.internal.example/api/v1/events",
				Token: "env.O2ROUTER_BILLING_TOKEN",
			},
			{Name: "stdout", Type: "jsonl"},
		},
	}
}
