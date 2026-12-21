package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/maximhq/bifrost/core/mcp/credstore"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/maximhq/bifrost/framework/livestore"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"

	"github.com/ahmedabdou14/o2router/cluster"
)

func TestSharedMCPAuthChanged(t *testing.T) {
	t.Parallel()
	for _, mode := range []schemas.MCPAuthType{schemas.MCPAuthTypeClientCredentials, schemas.MCPAuthTypeAWSSigV4} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			cfg := schemas.MCPClientConfig{
				ID: "local", AuthType: mode, ConnectionType: schemas.MCPConnectionTypeHTTP, NeedsSessionStickiness: new(true),
			}
			old := cfg
			if mode == schemas.MCPAuthTypeClientCredentials {
				old.ClientCredentials = &schemas.MCPClientCredentialsConfig{ClientSecret: schemas.NewSecretVar("old")}
				cfg.ClientCredentials = &schemas.MCPClientCredentialsConfig{ClientSecret: schemas.NewSecretVar("new")}
			} else {
				old.AWSSigV4 = &schemas.MCPAWSSigV4Config{Region: schemas.NewSecretVar("us-east-1")}
				cfg.AWSSigV4 = &schemas.MCPAWSSigV4Config{Region: schemas.NewSecretVar("us-west-2")}
			}
			perCall := credstore.NewCredStore(nil, nil, nil).RequiresPerCallConnection
			if !sharedMCPAuthChanged(perCall, &old, &cfg) {
				t.Fatal("rotation must replace the persistent connection")
			}
			cfg.Disabled = true
			if sharedMCPAuthChanged(perCall, &old, &cfg) {
				t.Fatal("must not dial a disabled client")
			}
			cfg.Disabled = false
			cfg.NeedsSessionStickiness = nil
			if sharedMCPAuthChanged(perCall, &old, &cfg) {
				t.Fatal("per-call client has no persistent connection to replace")
			}
			cfg.NeedsSessionStickiness = new(true)
			if mode == schemas.MCPAuthTypeClientCredentials {
				old.ClientCredentials.ClientSecret = cfg.ClientCredentials.ClientSecret.Clone()
			} else {
				old.AWSSigV4.Region = cfg.AWSSigV4.Region.Clone()
			}
			if sharedMCPAuthChanged(perCall, &old, &cfg) {
				t.Fatal("replaying the same row must not dial again")
			}
		})
	}
}

func TestConfigEventsReregisteredCarriesOnlyClientIDChanged(t *testing.T) {
	t.Parallel()
	for _, changed := range []bool{true, false} {
		after, _ := json.Marshal(map[string]any{
			"auth_type":         "oauth",
			"oauth_config_id":   "oc-secret-1",
			"client_id_changed": changed,
			"client_secret":     "s3cr3t",
		})
		events := configEvents([]configstore.AuditChange{{
			EventName: "mcp_client.reregistered", TargetType: "mcp_client", TargetID: "c-1", After: after,
		}}, "/api/mcp/client/c-1/reauthorize")
		if len(events) != 1 {
			t.Fatalf("events = %+v", events)
		}
		ev := events[0]
		var got map[string]any
		if ev.Payload != nil {
			if err := json.Unmarshal(ev.Payload, &got); err != nil {
				t.Fatal(err)
			}
		}
		want := map[string]any{}
		if changed {
			want["client_id_changed"] = true
		}
		if len(got) != len(want) || got["client_id_changed"] != want["client_id_changed"] {
			t.Fatalf("changed=%v: payload = %s", changed, ev.Payload)
		}
		if refOf(ev).ClientIDChanged != changed {
			t.Fatalf("changed=%v: ref = %+v", changed, refOf(ev))
		}
		if mcpReconnectEvents[ev.Type] {
			t.Fatal("mcp_client.reregistered must not force a credential reconnect")
		}
	}
}

// A side effect that fails after its refresh moved memory must run again on
// the next pass, though the store did not change in between.
func TestSettingsRetriesAFailedApply(t *testing.T) {
	t.Parallel()
	stored, held := 2, new(1)
	fail := true
	var applied int
	sync := settings("k", func(*lib.Config) *int { return held },
		func(*lib.Config, context.Context, ...livestore.RefreshOption) error {
			if *held != stored {
				held = new(stored)
			}
			return nil
		},
		func(*server, context.Context, ...livestore.RefreshOption) error {
			if fail {
				fail = false
				return errors.New("apply failed")
			}
			applied++
			return nil
		})
	s := &clusterSync{srv: &server{Config: &lib.Config{}}, pending: map[string]any{}}
	if err := sync(s, t.Context(), cluster.Event{}); err == nil {
		t.Fatal("the first apply must fail")
	}
	for range 2 {
		if err := sync(s, t.Context(), cluster.Event{}); err != nil {
			t.Fatal(err)
		}
	}
	if applied != 1 {
		t.Fatalf("applied %d times after the failure, want 1", applied)
	}
}
