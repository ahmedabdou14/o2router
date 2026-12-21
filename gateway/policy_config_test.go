package gateway_test

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/limits"
)

func TestReloadPolicyNumericContract(t *testing.T) {
	const bound int64 = 1 << 53
	makeYAML := func(t *testing.T, timeout, quotaFields string) gateway.FileConfig {
		t.Helper()
		cfg, err := gateway.ParseConfigBytes(fmt.Appendf(nil, `plugins:
  limits:
    enabled: true
    timeout: %s
    rules:
      - scope: global
        quotas: [{window: 1h, %s}]
`, timeout, quotaFields))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	for _, source := range []string{"typed", "yaml-nanos", "yaml-duration"} {
		t.Run(source, func(t *testing.T) {
			doc := func(ns, quota int64) gateway.FileConfig {
				timeout := time.Duration(ns)
				fields := fmt.Sprintf("max_tokens: %d", quota)
				switch source {
				case "yaml-nanos":
					return makeYAML(t, strconv.FormatInt(ns, 10), fields)
				case "yaml-duration":
					return makeYAML(t, timeout.String(), fields)
				default:
					return gateway.FileConfig{Plugins: map[string]any{"limits": limits.Config{
						Enabled: true, Timeout: timeout,
						Rules: []limits.ScopeRule{{Scope: "global", Quotas: []limits.QuotaRule{{Window: "1h", MaxTokens: quota}}}},
					}}}
				}
			}
			// Each of these nanosecond values must survive startup decoding.
			// As float64, bound and bound+1 are indistinguishable.
			for _, ns := range []int64{bound, bound + 1} {
				var got limits.Config
				if err := (plugin.Deps{}).DecodeSection(doc(ns, bound).Plugins["limits"], &got); err != nil || got.Timeout != time.Duration(ns) {
					t.Fatalf("timeout %d decoded as %v: %v", ns, got.Timeout, err)
				}
			}
			next := doc(bound, bound)
			f := limits.Factory()
			p, err := f.New(t.Context(), next.Plugins["limits"], plugin.Deps{})
			if err != nil {
				t.Fatal(err)
			}
			g, err := gateway.New(gateway.WithPlugin(p, f.Placement, f.Order),
				gateway.WithPolicyProvider(next, func(context.Context) (gateway.FileConfig, error) { return next, nil }))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = g.Close() })
			initial := g.Status().Value("policy")
			timeoutToken := strconv.FormatInt(bound, 10)
			if source == "yaml-duration" {
				timeoutToken = time.Duration(bound).String()
			}
			// A Go initial config can be followed by its on-disk wire form.
			next = makeYAML(t, timeoutToken, fmt.Sprintf("max_tokens: %d", bound))
			if err := g.ReloadPolicy(t.Context()); err != nil || g.Status().Value("policy") != initial {
				t.Fatalf("same YAML policy was not a no-op: %v", err)
			}
			for _, reject := range []gateway.FileConfig{
				doc(bound, bound+1), // exceeds the quota validator's exact limit
				doc(bound+1, bound), // changes a restart-only timeout by one ns
				makeYAML(t, timeoutToken, "max_tokens: 1.5"),
				makeYAML(t, timeoutToken, "max_tokens: 1, Max_Tokens: 2"),
			} {
				next = reject
				if err := g.ReloadPolicy(t.Context()); err == nil || g.Status().Value("policy") != initial {
					t.Fatal("invalid reload silently rounded or changed the active revision")
				}
			}
			next = doc(bound, bound-1)
			if err := g.ReloadPolicy(t.Context()); err != nil || g.Status().Value("policy") == initial {
				t.Fatalf("valid quota reload: %v", err)
			}
		})
	}
}
