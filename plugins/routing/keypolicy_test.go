package routing_test

import (
	"cmp"
	"context"
	"io"
	"log/slog"
	"slices"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/keypolicy"
	"github.com/ahmedabdou14/o2router/plugins/routing"
)

func TestKeyPolicyDedicatedModelsAndDefaultFallbacks(t *testing.T) {
	t.Parallel()
	p, err := routing.New(routing.Config{
		Enabled:  true,
		MaxChain: 4,
		Presets:  map[string]routing.Preset{"fast": {Models: []string{"openai/p1", "openai/p2"}}},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Cleanup() })

	pol := keypolicy.Policy{
		DedicatedModels:  []string{"openai/ded-a", "openai/ded-b"},
		DefaultFallbacks: []string{"openai/ded-b", "anthropic/def-c", "openai/def-d", "openai/def-e"},
	}
	cases := []struct {
		name string
		pol  *keypolicy.Policy
		// body runs through HTTPTransportPreHook when set; provider, model and
		// fallbacks are what Bifrost then parses from it.
		body      string
		reqType   schemas.RequestType
		provider  schemas.ModelProvider
		model     string
		fallbacks []schemas.Fallback
		wantChain []string
	}{
		{
			name: "dedicated fills a missing model and dedupes the chain to max_chain",
			pol:  &pol,
			// Fallback targets keep their own provider instead of the primary's.
			wantChain: []string{"openai/ded-a", "openai/ded-b", "anthropic/def-c", "openai/def-d"},
		},
		{
			name: "a blank model counts as missing",
			pol:  &pol, model: "   ",
			wantChain: []string{"openai/ded-a", "openai/ded-b", "anthropic/def-c", "openai/def-d"},
		},
		{
			name: "an explicit model keeps default fallbacks only",
			pol:  &pol, provider: schemas.OpenAI, model: "mine",
			wantChain: []string{"openai/mine", "openai/ded-b", "anthropic/def-c", "openai/def-d"},
		},
		{
			name: "explicit fallbacks win over the key's",
			pol:  &pol, provider: schemas.OpenAI, model: "mine",
			fallbacks: []schemas.Fallback{{Provider: schemas.OpenAI, Model: "theirs"}},
			wantChain: []string{"openai/mine", "openai/theirs"},
		},
		{
			name: "a models list turns the key policy off",
			pol:  &pol, body: `{"models":["openai/m1","openai/m2"]}`, provider: schemas.OpenAI, model: "m1",
			wantChain: []string{"openai/m1", "openai/m2"},
		},
		{
			name: "a preset turns the key policy off",
			pol:  &pol, body: `{"model":"@preset/fast"}`, provider: schemas.OpenAI, model: "p1",
			wantChain: []string{"openai/p1", "openai/p2"},
		},
		{
			name: "allow_fallbacks false keeps only the primary",
			pol:  &pol, body: `{"provider":{"allow_fallbacks":false}}`,
			wantChain: []string{"openai/ded-a"},
		},
		{
			name: "targets without a provider are skipped, custom providers are kept",
			pol: &keypolicy.Policy{
				DedicatedModels:  []string{"bare", "my-vllm/llama/3"},
				DefaultFallbacks: []string{"/x", "also-bare", "openai/y"},
			},
			wantChain: []string{"my-vllm/llama/3", "openai/y"},
		},
		{
			name: "default fallbacks alone never fill a missing model",
			pol:  &keypolicy.Policy{DefaultFallbacks: []string{"openai/def"}},
		},
		{
			name: "default fallbacks alone never fill a blank model",
			pol:  &keypolicy.Policy{DefaultFallbacks: []string{"openai/def"}}, model: "   ",
		},
		{
			name: "request types without fallbacks are left alone",
			pol:  &pol, reqType: schemas.EmbeddingRequest, provider: schemas.OpenAI, model: "embed",
		},
		{
			name:     "no key policy changes nothing",
			provider: schemas.OpenAI, model: "plain",
			wantChain: []string{"openai/plain"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			if tc.pol != nil {
				keypolicy.Set(ctx, *tc.pol)
			}
			if tc.body != "" {
				if resp, err := p.HTTPTransportPreHook(ctx, &schemas.HTTPRequest{Body: []byte(tc.body)}); err != nil || resp != nil {
					t.Fatalf("HTTPTransportPreHook: resp=%v err=%v", resp, err)
				}
			}
			reqType := cmp.Or(tc.reqType, schemas.ChatCompletionRequest)
			var req *schemas.BifrostRequest
			if reqType == schemas.EmbeddingRequest {
				req = &schemas.BifrostRequest{RequestType: reqType, EmbeddingRequest: &schemas.BifrostEmbeddingRequest{Provider: tc.provider, Model: tc.model}}
			} else {
				req = &schemas.BifrostRequest{RequestType: reqType, ChatRequest: &schemas.BifrostChatRequest{Provider: tc.provider, Model: tc.model, Fallbacks: tc.fallbacks}}
			}
			if err := p.PreRequestHook(ctx, req); err != nil {
				t.Fatalf("PreRequestHook: %v", err)
			}
			gotProvider, gotModel, gotFallbacks := req.GetRequestFields()
			if tc.wantChain == nil {
				if gotProvider != tc.provider || gotModel != tc.model || len(gotFallbacks) != 0 {
					t.Fatalf("request changed to %s/%s %v", gotProvider, gotModel, gotFallbacks)
				}
				return
			}
			chain := []string{string(gotProvider) + "/" + gotModel}
			for _, fb := range gotFallbacks {
				chain = append(chain, string(fb.Provider)+"/"+fb.Model)
			}
			if !slices.Equal(chain, tc.wantChain) {
				t.Fatalf("chain = %v, want %v", chain, tc.wantChain)
			}
		})
	}
}
