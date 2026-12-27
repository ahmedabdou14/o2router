package gateway

import (
	"fmt"
	"reflect"

	"github.com/maximhq/bifrost/core/schemas"
	configstoreTables "github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/livestore"
	"github.com/maximhq/bifrost/framework/livestore/registry"
	"github.com/tiendc/go-deepcopy"
)

// buildLiveStore composes provider_relay and websearch record-claim Interns
// callbacks into one shared livestore.Store before Bifrost loads providers,
// keys, proxy settings, or MCP clients.
func buildLiveStore(rt *providerRelayRuntime, ws *webSearchRuntime) (*livestore.Store, error) {
	if rt == nil && ws == nil {
		return nil, nil
	}
	opts := []livestore.StoreOption{
		livestore.KindOptions[registry.Provider](
			livestore.KindProvider,
			livestore.Interns[registry.Provider, struct{}](nil, func(rec *registry.Provider) **struct{} {
				if rt != nil {
					rt.rewriteProvider(rec)
				}
				if ws != nil {
					ws.internProvider(rec)
				}
				return nil
			}),
		),
	}
	if rt != nil {
		opts = append(opts, livestore.KindOptions[configstoreTables.GlobalProxyConfig](
			livestore.KindProxySettings,
			livestore.Interns[configstoreTables.GlobalProxyConfig, struct{}](nil, rt.internProxySettings),
		))
	}
	if ws != nil {
		opts = append(opts,
			livestore.KindOptions[registry.ProviderKey](
				livestore.KindProviderKey,
				livestore.Interns[registry.ProviderKey, struct{}](nil, ws.internProviderKey),
			),
			livestore.KindOptions[registry.MCPClient](
				livestore.KindMCPClient,
				livestore.Interns[registry.MCPClient, struct{}](nil, ws.internMCPClient),
			),
		)
	}
	live, err := livestore.New(opts...)
	if err != nil {
		return nil, fmt.Errorf("o2router: livestore: %w", err)
	}
	return live, nil
}

// cloneKeyAliases deep-clones schemas.KeyAliases, preserving unexported
// SecretVar env/vault reference fields with distinct pointers.
func cloneKeyAliases(src schemas.KeyAliases) schemas.KeyAliases {
	if len(src) == 0 {
		return nil
	}
	var out schemas.KeyAliases
	if err := deepcopy.Copy(&out, src); err != nil {
		panic(fmt.Errorf("o2router: clone key aliases: %w", err))
	}
	return out
}

func keyAliasesEqual(a, b schemas.KeyAliases) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}
