package gateway

import (
	"context"
	"strings"
	"sync/atomic"

	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/maximhq/bifrost/framework/livestore"
	"github.com/maximhq/bifrost/framework/livestore/registry"
	"github.com/maximhq/bifrost/plugins/routing"
	"github.com/maximhq/bifrost/plugins/routing/rules"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"
)

// Routing can send text to a classifier before masking and before the
// short circuit for fitting history. Caller scopes are not known here.
func compactRoutingCheck(cfg *lib.Config) func() bool {
	live := cfg.LiveStore.Collections
	tierRule := compactRoutingConflict(live.RoutingRules, func(r *registry.RoutingRule) bool {
		// Bifrost's model-router validator rejects references to the tier
		// variable but permits the same text in literals and local bindings.
		return r.EnabledValue() && strings.Contains(r.CelExpression, "complexity_tier") &&
			rules.ValidateModelRouterCEL(r.CelExpression) != nil
	})
	modelRouter := compactRoutingConflict(live.ModelRouters, func(r *registry.ModelRouter) bool {
		return r.Router.Routing != nil && r.Router.Routing.Enabled && usesClassifierModel(&r.Router.ComplexityAnalyzerConfig)
	})
	return func() bool {
		return (modelRouter() || tierRule() && usesClassifierModel(cfg.ComplexitySettings())) && cfg.IsPluginLoaded(routing.PluginName)
	}
}

func usesClassifierModel(cfg *configstore.ComplexityAnalyzerConfig) bool {
	return cfg != nil && (cfg.Semantic != nil || cfg.Classifier == configstore.ComplexityClassifierLLM ||
		cfg.Classifier == configstore.ComplexityClassifierDecision)
}

// Scan once before serving or starting cluster sync. Only changed records
// need CEL validation on reload, never the compact request itself.
func compactRoutingConflict[T any](records *livestore.Collection[T], matches func(*T) bool) func() bool {
	var count atomic.Int64
	records.Range(func(record *T) bool {
		if matches(record) {
			count.Add(1)
		}
		return true
	})
	records.Subscribe(func(_ context.Context, changes []livestore.Change[T]) {
		var delta int64
		for _, change := range changes {
			if change.Old != nil && matches(change.Old) {
				delta--
			}
			if change.New != nil && matches(change.New) {
				delta++
			}
		}
		count.Add(delta)
	})
	return func() bool { return count.Load() != 0 }
}
