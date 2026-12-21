package gateway

import (
	"context"
	"slices"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"

	"github.com/ahmedabdou14/o2router/cluster"
)

var (
	providerTags = []string{"Providers", "ProviderKeys", "DBKeys", "Models"}
	modelTags    = []string{"Models", "BaseModels", "Datasheet"}
	promptTags   = []string{"Prompts", "Folders", "Versions", "Sessions"}
)

// storeTags maps each config event's target type to the dashboard's RTK Query
// cache tags that show it. A peer that applied the event sends them to its /ws
// clients as a store_update, so a dashboard open on that node refetches what
// changed on another node.
var storeTags = map[string][]string{
	"virtual_key":                {"VirtualKeys", "ModelConfigs"},
	"team":                       {"Teams"},
	"customer":                   {"Customers"},
	"model_config":               {"ModelConfigs"},
	"provider_governance":        {"ProviderGovernance", "ModelConfigs"},
	"routing_rule":               {"RoutingRules"},
	"webhook":                    {"WebhookEndpoints"},
	"virtual_mcp":                {"VirtualMCPs", "VirtualKeys"},
	"model_router":               {"ModelRouters"},
	"complexity_analyzer_config": {"ComplexityAnalyzerConfig"},
	"provider":                   append(slices.Clone(providerTags), "VirtualKeys"),
	"provider_key":               providerTags,
	"config":                     {"Config"},
	"proxy_config":               {"Config"},
	"pricing":                    modelTags,
	"model_catalog":              modelTags,
	"pricing_override":           {"PricingOverrides"},
	"datasheet_override":         {"Datasheet", "Models"},
	"plugin":                     {"Plugins"},
	"prompt":                     promptTags,
	"prompt_folder":              promptTags,
	"prompt_version":             promptTags,
	"prompt_session":             promptTags,
	"feature_flag":               {"FeatureFlags"},
	"user_agent_mapping":         {"UserAgentMappings"},
	"mcp_client":                 {"MCPClients", "VirtualKeys"},
	"mcp_header_credential":      {"MCPPerUserHeaderCredentials", "MCPSessions"},
	"mcp_session":                {"MCPSessions"},
	"oauth_config":               {"MCPClients", "OAuth2Config"},
	"agent":                      {"Agents"},
	"relay":                      {"Relays"},
}

// allStoreTags is every tag in storeTags, sent after a resync, plus
// Notifications, which the resync cannot replay one by one.
var allStoreTags = func() []string {
	out := []string{"Notifications"}
	for _, tags := range storeTags {
		out = append(out, tags...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}()

// broadcastStoreUpdate sends tags to this node's /ws clients. Bifrost sends
// nothing itself after a write; the browser that made it refreshes its own
// cache.
func (s *clusterSync) broadcastStoreUpdate(tags []string) {
	if ws := s.srv.WebSocketHandler; ws != nil && len(tags) > 0 {
		ws.BroadcastUpdatesToClients(tags)
	}
}

// notificationScan is how many of the newest notifications a peer reads to
// find the one an event names.
const notificationScan = 50

// applyNotification delivers a notification published on another node to this
// node's /ws clients, through Bifrost's own role filter. The event carries only
// its ID; the row comes from the shared config store. A notification no longer
// among the newest is left to the dashboard's list refresh.
func (s *clusterSync) applyNotification(ctx context.Context, ev cluster.Event) error {
	ws := s.srv.WebSocketHandler
	store, ok := s.srv.Config.ConfigStore.(configstore.NotificationStore)
	if ws == nil || !ok {
		return nil
	}
	rows, err := store.ListNotifications(ctx, time.Time{}, "", notificationScan)
	if err != nil {
		return err
	}
	for i := range rows {
		if r := &rows[i]; r.ID == ev.TargetID {
			ws.BroadcastNotification(&schemas.Notification{
				ID: r.ID, Audience: schemas.NotificationAudience(r.Audience), RoleIDs: r.RoleIDs,
				Severity: schemas.NotificationSeverity(r.Severity), Title: r.Title, Message: r.Message,
				ActionLabel: r.ActionLabel, ActionPath: r.ActionPath, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
			})
			return nil
		}
	}
	ws.BroadcastUpdatesToClients([]string{"Notifications"})
	return nil
}
