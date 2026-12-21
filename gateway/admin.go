package gateway

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
)

const defaultAdminListen = "127.0.0.1:8081"

// AdminAPIConfig configures the opt-in admin listener that serves Bifrost's
// management API (/api, /ws, /metrics). The public listener never serves it, so
// with the admin listener off the management API is unreachable.
type AdminAPIConfig struct {
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// Listen is the admin bind address (default 127.0.0.1:8081).
	Listen string `json:"listen,omitempty" yaml:"listen,omitempty"`
	// AllowNonLoopback permits a bind address other than loopback.
	AllowNonLoopback bool `json:"allow_non_loopback,omitempty" yaml:"allow_non_loopback,omitempty"`
	// BifrostMCP also serves /v1/mcp, Bifrost's management API as MCP tools.
	BifrostMCP bool `json:"bifrost_mcp,omitempty" yaml:"bifrost_mcp,omitempty"`
	// MCPOAuthConsent lets the dashboard reach Bifrost's browser authorization endpoint.
	MCPOAuthConsent bool `json:"mcp_oauth_consent,omitempty" yaml:"mcp_oauth_consent,omitempty"`
	// Edge hardens the admin listener. Its route fields and server-wide bounds
	// (timeouts other than body_timeout, max_connections) are rejected, because
	// the admin route set is fixed and both listeners share one server.
	Edge *edge.Config `json:"edge,omitempty" yaml:"edge,omitempty"`
	// Audit configures optional durable sinks (JSONL file, async SIEM webhook)
	// for admin audit entries.
	Audit *AuditConfig `json:"audit,omitempty" yaml:"audit,omitempty"`
}

// adminBind is the resolved admin listener address.
type adminBind struct {
	cfg  AdminAPIConfig
	addr string
	ip   net.IP // nil when the host is a wildcard
	port int
}

// newAdminBind validates cfg against the public listener and returns nil when the
// admin listener is off.
func newAdminBind(cfg *AdminAPIConfig, publicHost string, publicPort int, log *slog.Logger) (*adminBind, error) {
	if cfg == nil || !cfg.Enabled {
		return nil, nil
	}
	c := *cfg
	if c.Listen == "" {
		c.Listen = defaultAdminListen
	}
	b, host, err := resolveAdminListen(c)
	if err != nil {
		return nil, err
	}
	if collides(host, b.ip, b.port, publicHost, publicPort) {
		return nil, fmt.Errorf("o2router: admin_api.listen %q collides with the public listener %s", c.Listen, net.JoinHostPort(publicHost, strconv.Itoa(publicPort)))
	}
	if b.exposed() {
		if !c.AllowNonLoopback {
			return nil, fmt.Errorf("o2router: admin_api.listen %q is not a loopback address; set admin_api.allow_non_loopback: true to expose the admin API beyond this host", c.Listen)
		}
		if c.Edge == nil || len(c.Edge.AllowedCIDRs) == 0 {
			log.Warn("o2router: the admin API listens beyond loopback with no admin_api.edge.allowed_cidrs; any host that reaches it can try admin credentials", "listen", c.Listen)
		}
	}
	if c.BifrostMCP {
		log.Warn("o2router: admin_api.bifrost_mcp serves /v1/mcp; admin changes made through its tool calls bypass the O2 Router audit log")
	}
	if c.Edge != nil {
		if err := checkAdminEdge(*c.Edge); err != nil {
			return nil, err
		}
	}
	if err := validateAuditConfig(c.Audit); err != nil {
		return nil, err
	}
	return b, nil
}

func resolveAdminListen(c AdminAPIConfig) (*adminBind, string, error) {
	host, portStr, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return nil, "", fmt.Errorf("o2router: admin_api.listen %q: %w", c.Listen, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, "", fmt.Errorf("o2router: admin_api.listen %q: invalid port", c.Listen)
	}
	b := &adminBind{cfg: c, addr: c.Listen, port: port}
	if !isWildcardHost(host) {
		tcp, err := net.ResolveTCPAddr("tcp", c.Listen)
		if err != nil {
			return nil, "", fmt.Errorf("o2router: admin_api.listen %q: %w", c.Listen, err)
		}
		b.ip = tcp.IP
	}
	return b, host, nil
}

func isWildcardHost(host string) bool {
	if host == "" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}

// collides compares ports alone when either host is a wildcard, since a wildcard
// bind takes the port on every address; otherwise it compares address and port.
func collides(adminHost string, adminIP net.IP, adminPort int, publicHost string, publicPort int) bool {
	if adminPort != publicPort {
		return false
	}
	if isWildcardHost(adminHost) || isWildcardHost(publicHost) {
		return true
	}
	pub, err := net.ResolveTCPAddr("tcp", net.JoinHostPort(publicHost, strconv.Itoa(publicPort)))
	if err != nil {
		return true
	}
	return pub.IP.Equal(adminIP)
}

func checkAdminEdge(c edge.Config) error {
	var bad []string
	if c.HeaderTimeout > 0 {
		bad = append(bad, "header_timeout")
	}
	if c.IdleTimeout > 0 {
		bad = append(bad, "idle_timeout")
	}
	if c.SendTimeout > 0 {
		bad = append(bad, "send_timeout")
	}
	if c.MaxConnections > 0 {
		bad = append(bad, "max_connections")
	}
	if c.MaxHeaderBytes > 0 {
		bad = append(bad, "max_header_bytes")
	}
	if len(bad) > 0 {
		return fmt.Errorf("o2router: admin_api.edge cannot set %v: they apply to the whole server, so set them on edge", bad)
	}
	return nil
}

// exposed reports whether the admin listener binds beyond loopback.
func (b *adminBind) exposed() bool { return b.ip == nil || !b.ip.IsLoopback() }

// isAdminConn reports whether ctx arrived on the admin listener. The local
// address comes from the accepted socket, so a client cannot choose it.
func (b *adminBind) isAdminConn(ctx *fasthttp.RequestCtx) bool {
	local, ok := ctx.LocalAddr().(*net.TCPAddr)
	if !ok || local.Port != b.port {
		return false
	}
	return b.ip == nil || local.IP.Equal(b.ip)
}

var errBasePath = errors.New("o2router: Bifrost server.base_path is not supported, because route checks run before Bifrost strips it; strip path prefixes at your reverse proxy instead")
