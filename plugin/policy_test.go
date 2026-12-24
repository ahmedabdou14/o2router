package plugin_test

import (
	"context"
	"testing"

	"github.com/ahmedabdou14/o2router/internal/livepolicy"
	"github.com/ahmedabdou14/o2router/plugin"
)

type sectionPolicy string

func (s sectionPolicy) PolicySection() string { return string(s) }
func (sectionPolicy) PolicyFields() []string  { return nil }
func (sectionPolicy) CompilePolicy(context.Context, any) (any, error) {
	return nil, nil
}

func TestPolicyFrom(t *testing.T) {
	t.Parallel()
	var active livepolicy.Publisher
	active.Publish("hash", map[string]any{livepolicy.SectionKey("rules"): "live"})
	pinned := context.WithValue(t.Context(), livepolicy.Key, active.Current())

	if got := plugin.PolicyFrom(t.Context(), sectionPolicy("rules"), "startup"); got != "startup" {
		t.Errorf("without a pin: %q", got)
	}
	if got := plugin.PolicyFrom(pinned, sectionPolicy("rules"), "startup"); got != "live" {
		t.Errorf("with a pin: %q", got)
	}
	if got := plugin.PolicyFrom(pinned, sectionPolicy("other"), "startup"); got != "startup" {
		t.Errorf("section missing from the revision: %q", got)
	}

	defer func() {
		if recover() == nil {
			t.Error("a compiled policy of another type silently fell back to the startup policy")
		}
	}()
	plugin.PolicyFrom(pinned, sectionPolicy("rules"), 1)
}
