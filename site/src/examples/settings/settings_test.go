package settings_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"

	"github.com/ahmedabdou14/o2router/dashboard"
	"github.com/ahmedabdou14/o2router/gateway"
)

func TestSettingsExamplesDecode(t *testing.T) {
	for key, value := range map[string]string{
		"O2ROUTER_AUTH_PROXY_CIDR": "127.0.0.1/32", "O2ROUTER_VALKEY_URL": "redis://127.0.0.1:6379",
		"O2ROUTER_PG_HOST": "db.example", "O2ROUTER_PG_PORT": "5432", "O2ROUTER_PG_DB": "o2router",
		"O2ROUTER_PG_USER": "example", "O2ROUTER_PG_PASSWORD": "example",
		"O2ROUTER_OIDC_CLIENT_SECRET": "example", "O2ROUTER_COOKIE_SECRET": strings.Repeat("x", 32),
		"O2ROUTER_ENCRYPTION_KEY": strings.Repeat("y", 32), "O2ROUTER_SETUP_TOKEN": "example",
		"O2ROUTER_PROVIDER_KEY": "example", "O2ROUTER_AUDIT_TOKEN": "example",
	} {
		t.Setenv(key, value)
	}
	for _, ext := range []string{"*.yaml", "*.json"} {
		files, err := filepath.Glob(ext)
		if err != nil || len(files) == 0 {
			t.Fatalf("no %s fixtures: %v", ext, err)
		}
		for _, file := range files {
			t.Run(file, func(t *testing.T) {
				b, err := os.ReadFile(filepath.Clean(file))
				if err != nil {
					t.Fatal(err)
				}
				switch {
				case strings.HasSuffix(file, ".json"):
					err = json.Unmarshal(b, new(lib.ConfigData))
				case strings.HasPrefix(file, "dashboard-"):
					_, err = dashboard.ParseConfigBytes(b)
				default:
					_, err = gateway.ParseConfigBytes(b)
				}
				if err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}
