package recipes

import "github.com/ahmedabdou14/o2router/plugins/apikeys"

// APIKeysSettings requires an O2 Router API key on every request and accepts one
// static key, stored only as the digest in O2ROUTER_EXAMPLE_KEY_HASH, that may
// call a single model.
func APIKeysSettings() apikeys.Config {
	return apikeys.Config{
		Enabled: true,
		Backend: apikeys.BackendStatic,
		Mode:    apikeys.ModeExclusive,
		Keys: []apikeys.StaticKey{{
			ID:            "billing-service",
			Name:          "Billing service",
			Hash:          "env.O2ROUTER_EXAMPLE_KEY_HASH",
			Team:          apikeys.Scope{ID: "finance", Name: "Finance"},
			AllowedModels: []string{"openai/gpt-4o-mini"},
		}},
	}
}
