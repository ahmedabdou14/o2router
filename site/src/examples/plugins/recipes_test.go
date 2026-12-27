package recipes

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/metric/noop"

	"github.com/ahmedabdou14/o2router"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/cfgutil"
	"github.com/ahmedabdou14/o2router/plugin"
	"github.com/ahmedabdou14/o2router/plugins/apikeys"
	"github.com/ahmedabdou14/o2router/plugins/cachesalt"
	"github.com/ahmedabdou14/o2router/plugins/compaction"
	"github.com/ahmedabdou14/o2router/plugins/jwtauth"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/mcpguard"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/plugins/scrub"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/plugins/websearch"
)

func TestRecipeFormatsBuildTheSamePlugin(t *testing.T) {
	t.Setenv("O2ROUTER_EXAMPLE_KEY_HASH", strings.Repeat("a", 64))
	t.Setenv("O2ROUTER_EXAMPLE_VK_PLATFORM", "example-platform")
	t.Setenv("O2ROUTER_EXAMPLE_VK_RESEARCH", "example-research")
	t.Setenv("O2ROUTER_CACHE_SALT_SECRET", strings.Repeat("x", 32))
	t.Setenv("O2ROUTER_BILLING_TOKEN", "example-only")
	t.Setenv("O2ROUTER_BRAVE_SEARCH_KEY", "example-brave-key")
	for _, r := range []recipeCase{
		recipe(scrub.Factory(), ScrubSettings),
		recipe(jwtauth.Factory(), JWTAuthSettings),
		recipe(apikeys.Factory(), APIKeysSettings),
		recipe(routing.Factory(), RoutingSettings),
		recipe(pii.Factory(), PIISettings),
		recipe(websearch.Factory(), WebSearchSettings),
		recipe(compaction.Factory(), CompactionSettings),
		recipe(limits.Factory(), LimitsSettings),
		recipe(cachesalt.Factory(), CacheSaltSettings),
		recipe(mcpguard.Factory(), MCPGuardSettings),
		recipe(usage.Factory(), UsageSettings),
	} {
		t.Run(r.name, r.run)
	}
}

type recipeCase struct {
	name string
	run  func(*testing.T)
}

// recipe checks that the YAML and Go tabs of one recipe decode to the same
// typed config, with env.* references compared as written, and that the
// factory accepts the Go value the way the gateway hands it typed sections.
func recipe[C any](factory plugin.Factory, settings func() C) recipeCase {
	return recipeCase{factory.Name, func(t *testing.T) {
		t.Helper()
		data, err := os.ReadFile(filepath.Clean(factory.Name + ".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		file, err := gateway.ParseConfigBytes(data)
		if err != nil {
			t.Fatal(err)
		}
		section, err := cfgutil.LiteralObject(settings())
		if err != nil {
			t.Fatal(err)
		}
		var fromYAML, fromGo C
		if err := cfgutil.DecodeLiteral(file.Plugins[factory.Name], &fromYAML); err != nil {
			t.Fatal(err)
		}
		if err := cfgutil.DecodeLiteral(section, &fromGo); err != nil {
			t.Fatal(err)
		}
		if len(file.Plugins) != 1 || section["enabled"] != true || !reflect.DeepEqual(fromYAML, fromGo) {
			t.Fatalf("recipe must enable one identical policy in both formats:\nYAML: %+v\nGo: %+v", fromYAML, fromGo)
		}
		p, err := factory.New(t.Context(), settings(), plugin.Deps{
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Meter:  noop.NewMeterProvider().Meter("docs"), Status: plugin.NewStatusRegistry(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Cleanup(); err != nil {
			t.Fatal(err)
		}
	}}
}

func TestSDKLoadsPluginRecipe(t *testing.T) {
	t.Setenv("APP_DIR", t.TempDir())
	t.Setenv("O2ROUTER_CONFIG", "scrub.yaml")
	for _, key := range []string{"APP_HOST", "APP_PORT", "LOG_LEVEL", "O2ROUTER_ADMIN_LISTEN", "TLS_CA_FILE"} {
		t.Setenv(key, "")
	}
	gw, err := o2router.New(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if gw.Status().Value("scrub") == nil {
		t.Error("scrub recipe did not activate the built-in plugin")
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestEmbeddedExample(t *testing.T) {
	gw, err := LimitedGateway(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
}
