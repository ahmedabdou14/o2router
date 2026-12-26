package gateway

import (
	"fmt"

	"github.com/maximhq/bifrost/core/schemas"
	configstoreTables "github.com/maximhq/bifrost/framework/configstore/tables"
	"github.com/maximhq/bifrost/framework/livestore"
	"github.com/maximhq/bifrost/framework/livestore/registry"
)

// buildLiveStore constructs a single shared livestore.Store composing
// provider_relay and websearch record-claim Interns callbacks before
// Bifrost loads providers, keys, proxy settings, or MCP clients.
func buildLiveStore(rt *providerRelayRuntime, ws *webSearchRuntime) (*livestore.Store, error) {
	if rt == nil && ws == nil {
		return nil, nil
	}
	var opts []livestore.StoreOption
	opts = append(opts, livestore.KindOptions[registry.Provider](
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
	))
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
		AzureAliasCfg:         cloneAzureAliasCfg(src.AzureAliasCfg),
		VertexAliasCfg:        cloneVertexAliasCfg(src.VertexAliasCfg),
		BedrockAliasCfg:       cloneBedrockAliasCfg(src.BedrockAliasCfg),
		ReplicateAliasCfg:     cloneReplicateAliasCfg(src.ReplicateAliasCfg),
		BasetenAliasCfg:       cloneBasetenAliasCfg(src.BasetenAliasCfg),
	}
	return out
}

func cloneAzureAliasCfg(src *schemas.AzureAliasCfg) *schemas.AzureAliasCfg {
	if src == nil {
		return nil
	}
	return &schemas.AzureAliasCfg{
		APIVersion:            clonePtr(src.APIVersion),
		AnthropicVersion:      clonePtr(src.AnthropicVersion),
		Endpoint:              cloneSecretVar(src.Endpoint),
		UseSpeechEndpoints:    clonePtr(src.UseSpeechEndpoints),
		UseVoiceLiveEndpoints: clonePtr(src.UseVoiceLiveEndpoints),
	}
}

func cloneVertexAliasCfg(src *schemas.VertexAliasCfg) *schemas.VertexAliasCfg {
	if src == nil {
		return nil
	}
	return &schemas.VertexAliasCfg{
		ProjectID:         cloneSecretVar(src.ProjectID),
		ProjectNumber:     cloneSecretVar(src.ProjectNumber),
		ForceSingleRegion: clonePtr(src.ForceSingleRegion),
		VertexEndpoint:    clonePtr(src.VertexEndpoint),
	}
}

func cloneBedrockAliasCfg(src *schemas.BedrockAliasCfg) *schemas.BedrockAliasCfg {
	if src == nil {
		return nil
	}
	return &schemas.BedrockAliasCfg{
		InferenceProfileARN: cloneSecretVar(src.InferenceProfileARN),
	}
}

func cloneReplicateAliasCfg(src *schemas.ReplicateAliasCfg) *schemas.ReplicateAliasCfg {
	if src == nil {
		return nil
	}
	return &schemas.ReplicateAliasCfg{
		UseDeploymentsEndpoint: clonePtr(src.UseDeploymentsEndpoint),
	}
}

func cloneBasetenAliasCfg(src *schemas.BasetenAliasCfg) *schemas.BasetenAliasCfg {
	if src == nil {
		return nil
	}
	return &schemas.BasetenAliasCfg{
		DeploymentURL: cloneSecretVar(src.DeploymentURL),
	}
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
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || !aliasConfigEqual(va, vb) {
			return false
		}
	}
	return true
}

func aliasConfigEqual(a, b schemas.AliasConfig) bool {
	if a.ModelID != b.ModelID ||
		a.Description != b.Description ||
		!ptrEqual(a.ModelName, b.ModelName) ||
		!ptrEqual(a.ModelFamily, b.ModelFamily) ||
		!secretVarEqual(a.Region, b.Region) ||
		!secretVarEqual(a.ProjectID, b.ProjectID) ||
		!ptrEqual(a.UseAnthropicEndpoints, b.UseAnthropicEndpoints) ||
		!ptrEqual(a.UseOpenAIEndpoints, b.UseOpenAIEndpoints) ||
		!ptrEqual(a.ServiceTier, b.ServiceTier) {
		return false
	}
	return azureAliasEqual(a.AzureAliasCfg, b.AzureAliasCfg) &&
		vertexAliasEqual(a.VertexAliasCfg, b.VertexAliasCfg) &&
		bedrockAliasEqual(a.BedrockAliasCfg, b.BedrockAliasCfg) &&
		replicateAliasEqual(a.ReplicateAliasCfg, b.ReplicateAliasCfg) &&
		basetenAliasEqual(a.BasetenAliasCfg, b.BasetenAliasCfg)
}

func azureAliasEqual(a, b *schemas.AzureAliasCfg) bool {
	if a == nil || b == nil {
		return a == b
	}
	return ptrEqual(a.APIVersion, b.APIVersion) &&
		ptrEqual(a.AnthropicVersion, b.AnthropicVersion) &&
		secretVarEqual(a.Endpoint, b.Endpoint) &&
		ptrEqual(a.UseSpeechEndpoints, b.UseSpeechEndpoints) &&
		ptrEqual(a.UseVoiceLiveEndpoints, b.UseVoiceLiveEndpoints)
}

func vertexAliasEqual(a, b *schemas.VertexAliasCfg) bool {
	if a == nil || b == nil {
		return a == b
	}
	return secretVarEqual(a.ProjectID, b.ProjectID) &&
		secretVarEqual(a.ProjectNumber, b.ProjectNumber) &&
		ptrEqual(a.ForceSingleRegion, b.ForceSingleRegion) &&
		ptrEqual(a.VertexEndpoint, b.VertexEndpoint)
}

func bedrockAliasEqual(a, b *schemas.BedrockAliasCfg) bool {
	if a == nil || b == nil {
		return a == b
	}
	return secretVarEqual(a.InferenceProfileARN, b.InferenceProfileARN)
}

func replicateAliasEqual(a, b *schemas.ReplicateAliasCfg) bool {
	if a == nil || b == nil {
		return a == b
	}
	return ptrEqual(a.UseDeploymentsEndpoint, b.UseDeploymentsEndpoint)
}

func basetenAliasEqual(a, b *schemas.BasetenAliasCfg) bool {
	if a == nil || b == nil {
		return a == b
	}
	return secretVarEqual(a.DeploymentURL, b.DeploymentURL)
}

func secretVarEqual(a, b *schemas.SecretVar) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equals(b)
}

func ptrEqual[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
