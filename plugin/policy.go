package plugin

import (
	"context"
	"fmt"

	"github.com/ahmedabdou14/o2router/internal/livepolicy"
)

// PolicyCompiler is an optional interface for a plugin whose settings can
// change through Gateway.ReloadPolicy. Read the result with PolicyFrom. The
// section must have "enabled: true" in the configuration given to
// gateway.WithPolicyProvider, also for a plugin added with gateway.WithPlugin.
type PolicyCompiler interface {
	// PolicySection is the plugin's key under "plugins:" in o2router.yaml.
	PolicySection() string
	// PolicyFields lists the top-level keys of the section that may change
	// without a restart. A change to any other key rejects the reload. "enabled"
	// cannot be listed. Never list a key that can hold a credential: the admin
	// status shows a hash of these values.
	PolicyFields() []string
	// CompilePolicy validates the listed fields and returns an immutable
	// policy. raw holds only those fields. Decode it with Deps.DecodeSection, as
	// in Factory.New. The gateway calls it at startup and on each reload while
	// requests are running, and discards the result if any other section fails,
	// so it must not change the plugin's state. A nil policy is an error.
	CompilePolicy(ctx context.Context, raw any) (any, error)
}

// PolicyFrom returns the policy c compiled for the revision pinned to this
// request, or startup when ctx carries no revision, as when live policy is off.
// Every hook of a request sees the same revision. Each WebSocket turn, and each
// step that sets up a Realtime or Live session, takes the revision active when
// it starts.
//
// It panics if CompilePolicy returned a type other than T, because falling back
// would keep enforcing the startup policy after a successful reload. Bifrost does
// not recover panics in every MCP hook, so test the plugin through the gateway.
func PolicyFrom[T any](ctx context.Context, c PolicyCompiler, startup T) T {
	section := c.PolicySection()
	compiled, ok := livepolicy.From(ctx).Lookup(livepolicy.SectionKey(section))
	if !ok {
		return startup
	}
	policy, ok := compiled.(T)
	if !ok {
		panic(fmt.Sprintf("plugin: policy section %q compiled to %T, not %T", section, compiled, startup))
	}
	return policy
}
