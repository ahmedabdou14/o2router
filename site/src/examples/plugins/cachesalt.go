package recipes

import "github.com/ahmedabdou14/o2router/plugins/cachesalt"

// CacheSaltSettings is the plugins.cachesalt section of o2router.yaml.
func CacheSaltSettings() cachesalt.Config {
	return cachesalt.Config{ //nolint:gosec // HMACSecret is an environment reference.
		Enabled:           true,
		Scope:             "auto",
		HMACSecret:        "env.O2ROUTER_CACHE_SALT_SECRET",
		StrictExtraParams: true,
		OnDisallowed:      "reject",
		BlockAsync:        true,
	}
}
