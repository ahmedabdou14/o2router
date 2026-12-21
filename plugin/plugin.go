// Package plugin is the contract between O2 Router and its compiled-in Bifrost
// plugins: the Factory that wires a plugin from its o2router.yaml section, the
// runtime Deps it receives, the optional Drainer shutdown hook, and strict
// config decoding helpers. It never depends on Bifrost transports or
// framework, so a plugin built against it stays a plain schemas.BasePlugin.
package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/maximhq/bifrost/core/schemas"
	"go.opentelemetry.io/otel/metric"

	"github.com/ahmedabdou14/o2router/internal/cfgutil"
	"github.com/ahmedabdou14/o2router/internal/egress"
)

// Deps provides shared runtime dependencies to a plugin Factory.
type Deps struct {
	Logger *slog.Logger
	Meter  metric.Meter
	Status *StatusRegistry
	// Egress is the process outbound HTTP policy. Plugins build per-caller
	// clients from it. The zero value dials directly and ignores ambient proxies.
	Egress egress.Options
}

// Factory registers a compiled-in Bifrost plugin that can be enabled via its
// matching key under "plugins:" in o2router.yaml.
type Factory struct {
	Name      string
	Placement schemas.PluginPlacement
	Order     int
	New       func(ctx context.Context, raw any, deps Deps) (schemas.BasePlugin, error)
}

// Drainer is an optional interface a Bifrost plugin may implement so the
// gateway settles open in-flight requests if the drain timeout expires before exit.
type Drainer interface {
	EndRequests(ctx context.Context) (int, error)
}

// TopicBudget is the cluster topic for budget alerts.
const TopicBudget = "budget"

// Event is a notice a plugin sends to every gateway node. Admins read events
// on /api/o2router/cluster/events, so they carry IDs and counts, never secrets,
// prompts or credentials.
type Event struct {
	Topic      string
	Type       string
	TargetType string
	TargetID   string
	Payload    json.RawMessage
}

// ClusterPublisher is an optional interface a plugin implements to publish
// Events. With clustering on over a shared bus, the gateway calls
// SetClusterPublish once before serving traffic. publish never blocks: it
// queues the event and drops it when the bus falls behind. Only TopicBudget is
// accepted.
type ClusterPublisher interface {
	SetClusterPublish(publish func(Event))
}

// DecodeSection strictly decodes a plugin's raw config section into dst,
// resolving whole-value "env.VAR" references once. Sections from o2router.yaml
// arrive with their references unresolved. Keys match exactly, unknown keys
// are errors, and a time.Duration field takes a Go duration string ("30s") or
// integer nanoseconds.
func (Deps) DecodeSection(raw, dst any) error {
	// Normalize typed Go settings before walking the same tree as YAML.
	if _, ok := raw.(map[string]any); !ok && raw != nil {
		obj, err := cfgutil.LiteralObject(raw)
		if err != nil {
			return fmt.Errorf("decode plugin config: %w", err)
		}
		raw = obj
	}
	if err := cfgutil.Decode(raw, dst); err != nil {
		return fmt.Errorf("decode plugin config: %w", err)
	}
	return nil
}
