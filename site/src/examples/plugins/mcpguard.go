package recipes

import (
	"time"

	"github.com/ahmedabdou14/o2router/plugins/mcpguard"
)

// MCPGuardSettings is the plugins.mcpguard section of o2router.yaml.
func MCPGuardSettings() mcpguard.Config {
	return mcpguard.Config{
		Enabled:           true,
		AllowedHosts:      []string{"tools.internal.example"},
		ToolTimeout:       20 * time.Second,
		DefaultToolPolicy: "deny",
		Rules: []mcpguard.ToolRule{{
			Scope:        "global",
			AllowClients: []string{"docs"},
			AllowTools:   []string{"docs/search_*"},
		}},
	}
}
