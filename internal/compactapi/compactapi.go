// Package compactapi names the portable compaction route and identifies its
// summary call to the regular inference pipeline.
package compactapi

import "context"

const (
	Path       = "/v1/o2router/compact"
	PluginName = "o2router.compaction"
)

type SummaryCall struct{}

// ProviderInjectsTools carries the gateway's func(provider string) bool.
// Bifrost can add provider tools after the last plugin admission check.
type ProviderInjectsTools struct{}

func IsSummaryCall(ctx context.Context) bool {
	return ctx.Value(SummaryCall{}) != nil
}
