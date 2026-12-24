package plugin

import (
	"context"
	"fmt"

	"github.com/ahmedabdou14/o2router/internal/livepolicy"
)

// PolicyCompiler is an optional interface for a plugin whose settings can
// change through Gateway.ReloadPolicy. Read the result with PolicyFrom.
type PolicyCompiler interface {
	// PolicySection is the plugin's key under "plugins:" in o2router.yaml.
	PolicySection() string
	// PolicyFields lists the top-level keys of the section that may change
	// without a restart. A change to any other key rejects the reload. Never
	// list a key that can hold a credential: the admin status shows a hash of
	// these values.
	PolicyFields() []string
	// CompilePolicy validates the listed fields and returns an immutable
	// policy. As in Factory.New, decode raw with Deps.DecodeSection. The gateway
	// calls it at startup and on each reload while requests are running, and
	// discards the result if any other section fails, so it must not change the
	// plugin's state.
	CompilePolicy(ctx context.Context, raw any) (any, error)
}

// PolicyFrom returns the policy c compiled for the revision pinned to this
// request, or startup when ctx carries no revision, as when live policy is off.
// It panics if CompilePolicy returned a type other than T, because falling back
// would keep enforcing the startup policy after a successful reload.
//
// PreRequestHook, the LLM hooks and HTTPTransportStreamChunkHook carry the pin.
// Bifrost gives the other transport hooks a context without it, which yields
// startup. In HTTPTransportPreAuthHook and HTTPTransportPreHook, pass
// ctx.Root().GetParentCtxWithUserValues() and do not keep that context. Save the
// policy there with ctx.SetValue if HTTPTransportResponseHeadersHook or
// HTTPTransportPostHook needs it.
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
