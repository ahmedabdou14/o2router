package gateway

import (
	"fmt"
	"reflect"

	"github.com/maximhq/bifrost/core/schemas"
	configstoreTables "github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/livestore"
	"github.com/maximhq/bifrost/framework/livestore/registry"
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

// cloneKeyAliases deep-clones schemas.KeyAliases, using SecretVar.Clone so
// unexported env/vault reference fields survive cloning.
func cloneKeyAliases(src schemas.KeyAliases) schemas.KeyAliases {
	if len(src) == 0 {
		return nil
	}
	out := make(schemas.KeyAliases, len(src))
	for k, v := range src {
		out[k] = cloneAliasConfig(v)
	}
	return out
}

func cloneAliasConfig(src schemas.AliasConfig) schemas.AliasConfig {
	out := schemas.AliasConfig{
		ModelID:               src.ModelID,
		ModelName:             clonePtr(src.ModelName),
		ModelFamily:           clonePtr(src.ModelFamily),
		Description:           src.Description,
		Region:                cloneSecretVar(src.Region),
		ProjectID:             cloneSecretVar(src.ProjectID),
		UseAnthropicEndpoints: clonePtr(src.UseAnthropicEndpoints),
		UseOpenAIEndpoints:    clonePtr(src.UseOpenAIEndpoints),
		ServiceTier:           clonePtr(src.ServiceTier),
	}
	if a := src.AzureAliasCfg; a != nil {
		out.AzureAliasCfg = &schemas.AzureAliasCfg{
			APIVersion:            clonePtr(a.APIVersion),
			AnthropicVersion:      clonePtr(a.AnthropicVersion),
			Endpoint:              cloneSecretVar(a.Endpoint),
			UseSpeechEndpoints:    clonePtr(a.UseSpeechEndpoints),
			UseVoiceLiveEndpoints: clonePtr(a.UseVoiceLiveEndpoints),
		}
	}
	if v := src.VertexAliasCfg; v != nil {
		out.VertexAliasCfg = &schemas.VertexAliasCfg{
			ProjectID:         cloneSecretVar(v.ProjectID),
			ProjectNumber:     cloneSecretVar(v.ProjectNumber),
			ForceSingleRegion: clonePtr(v.ForceSingleRegion),
			VertexEndpoint:    clonePtr(v.VertexEndpoint),
		}
	}
	if b := src.BedrockAliasCfg; b != nil {
		out.BedrockAliasCfg = &schemas.BedrockAliasCfg{
			InferenceProfileARN: cloneSecretVar(b.InferenceProfileARN),
		}
	}
	if r := src.ReplicateAliasCfg; r != nil {
		out.ReplicateAliasCfg = &schemas.ReplicateAliasCfg{
			UseDeploymentsEndpoint: clonePtr(r.UseDeploymentsEndpoint),
		}
	}
	if b := src.BasetenAliasCfg; b != nil {
		out.BasetenAliasCfg = &schemas.BasetenAliasCfg{
			DeploymentURL: cloneSecretVar(b.DeploymentURL),
		}
	}
	return out
}

func cloneSecretVar(s *schemas.SecretVar) *schemas.SecretVar {
	if s == nil {
		return nil
	}
	return s.Clone()
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func keyAliasesEqual(a, b schemas.KeyAliases) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}
