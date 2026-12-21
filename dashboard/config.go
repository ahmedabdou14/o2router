package dashboard

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ahmedabdou14/o2router/dashboard/auth"
	"github.com/ahmedabdou14/o2router/dashboard/branding"
	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/internal/cfgutil"
	"github.com/ahmedabdou14/o2router/internal/egress"
	"github.com/ahmedabdou14/o2router/internal/netutil"
)

const (
	// DefaultListen is where cmd/o2router-ui listens without configuration.
	DefaultListen = "0.0.0.0:8082"
	// DefaultAPIURL is the gateway admin listener's default address.
	DefaultAPIURL = "http://127.0.0.1:8081"

	defaultDrainTimeout = 30 * time.Second
)

// FileConfig is the o2router-ui.yaml schema.
type FileConfig struct {
	Listen string `json:"listen,omitempty" yaml:"listen,omitempty"`
	// APIURL is the gateway admin listener, for example http://127.0.0.1:8081.
	APIURL string `json:"api_url,omitempty" yaml:"api_url,omitempty"`
	// MCPOAuthConsent forwards the native browser authorization step to api_url.
	MCPOAuthConsent bool `json:"mcp_oauth_consent,omitempty" yaml:"mcp_oauth_consent,omitempty"`
	// AllowInsecureUpstream permits a plain http:// APIURL on a non-loopback host.
	AllowInsecureUpstream bool `json:"allow_insecure_upstream,omitempty" yaml:"allow_insecure_upstream,omitempty"`
	// AirGapUI keeps the dashboard free of external origins. Nil means true.
	AirGapUI     *bool            `json:"air_gap_ui,omitempty" yaml:"air_gap_ui,omitempty"`
	Edge         *edge.Config     `json:"edge,omitempty" yaml:"edge,omitempty"`
	Auth         *auth.Config     `json:"auth,omitempty" yaml:"auth,omitempty"`
	Branding     *branding.Config `json:"branding,omitempty" yaml:"branding,omitempty"`
	Egress       *egress.Config   `json:"egress,omitempty" yaml:"egress,omitempty"`
	DrainTimeout time.Duration    `json:"drain_timeout,omitempty" yaml:"drain_timeout,omitempty"`
}

// LoadedConfig is o2router-ui.yaml after LoadFileConfig.
type LoadedConfig struct {
	File FileConfig
	// Egress is the outbound policy from the egress section and TLS_CA_FILE.
	Egress egress.Options
}

// LoadFileConfig reads o2router-ui.yaml, resolves env.* references and applies
// the egress policy with TLS_CA_FILE. Only an empty path skips the file.
func LoadFileConfig(path, tlsCAFile string) (LoadedConfig, error) {
	var data []byte
	if path != "" {
		var err error
		data, err = os.ReadFile(filepath.Clean(path))
		if err != nil {
			return LoadedConfig{}, fmt.Errorf("read o2router-ui config: %w", err)
		}
	}
	wrap := func(err error) error {
		if data == nil {
			return err
		}
		return fmt.Errorf("parse o2router-ui config %s: %w", path, err)
	}
	cfg, err := ParseConfigBytes(data)
	if err != nil {
		return LoadedConfig{}, wrap(err)
	}
	var egCfg egress.Config
	if cfg.Egress != nil {
		egCfg = *cfg.Egress
	}
	eg, err := egress.Resolve(egCfg, tlsCAFile)
	if err != nil {
		return LoadedConfig{}, wrap(fmt.Errorf("egress: %w", err))
	}
	return LoadedConfig{File: cfg, Egress: eg}, nil
}

// ParseConfigBytes strictly decodes YAML (or JSON) with whole-value env.*
// resolution.
func ParseConfigBytes(data []byte) (FileConfig, error) {
	raw, err := cfgutil.ParseYAML(data)
	if err != nil {
		return FileConfig{}, fmt.Errorf("decode o2router-ui config: %w", err)
	}
	if err := checkRenamed(raw); err != nil {
		return FileConfig{}, fmt.Errorf("decode o2router-ui config: %w", err)
	}
	var cfg FileConfig
	if err := cfgutil.Decode(raw, &cfg); err != nil {
		return FileConfig{}, fmt.Errorf("decode o2router-ui config: %w", err)
	}
	return cfg, nil
}

// checkRenamed runs before strict decoding so FileConfig carries no legacy
// fields.
func checkRenamed(raw any) error {
	if cfgutil.Has(raw, "front") {
		return errors.New("front was renamed to edge; rename it in o2router-ui.yaml")
	}
	if cfgutil.Has(raw, "dashboard") {
		return errors.New("dashboard was renamed to auth; rename it in o2router-ui.yaml")
	}
	for _, c := range []struct {
		section string
		renamed map[string]string
	}{{"edge", edge.RenamedKeys}, {"auth", auth.RenamedKeys}} {
		if err := cfgutil.CheckRenamed(raw, c.renamed, c.section); err != nil {
			return fmt.Errorf("%w; rename it in o2router-ui.yaml", err)
		}
	}
	return nil
}

func (c *FileConfig) applyDefaults() {
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.APIURL == "" {
		c.APIURL = DefaultAPIURL
	}
	if c.DrainTimeout <= 0 {
		c.DrainTimeout = defaultDrainTimeout
	}
}

// AirGap reports the effective air_gap_ui setting.
func (c FileConfig) AirGap() bool {
	return c.AirGapUI == nil || *c.AirGapUI
}

// upstream is a validated api_url.
type upstream struct {
	tls      bool
	host     string // host without port, for SNI and the Host header
	addr     string // host:port
	hostPort string // Host header value
}

func parseUpstream(raw string, allowInsecure bool) (upstream, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return upstream{}, fmt.Errorf("api_url: %w", err)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return upstream{}, errors.New("api_url must be scheme://host[:port] with no credentials, path or query")
	}
	host := u.Hostname()
	if host == "" {
		return upstream{}, errors.New("api_url needs a host")
	}
	var up upstream
	port := u.Port()
	switch u.Scheme {
	case "https":
		up.tls = true
		if port == "" {
			port = "443"
		}
	case "http":
		if port == "" {
			port = "80"
		}
		if !netutil.IsLoopbackHost(host) && !allowInsecure {
			return upstream{}, fmt.Errorf("api_url %s sends admin credentials in clear text to a non-loopback host; use https:// or set allow_insecure_upstream: true", u.Host)
		}
	default:
		return upstream{}, fmt.Errorf("api_url scheme %q must be http or https", u.Scheme)
	}
	up.host = host
	up.addr = net.JoinHostPort(host, port)
	up.hostPort = u.Host
	return up, nil
}

func (u upstream) scheme() string {
	if u.tls {
		return "https"
	}
	return "http"
}
