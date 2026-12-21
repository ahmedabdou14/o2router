package auth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/valyala/fasthttp"
	"golang.org/x/net/http/httpguts"

	"github.com/ahmedabdou14/o2router/internal/adminrbac"
	"github.com/ahmedabdou14/o2router/internal/netutil"
	"github.com/ahmedabdou14/o2router/internal/oidcutil"
)

// Auth modes.
const (
	AuthModeOIDC           = "oidc"
	AuthModeTrustedHeaders = "trusted_headers"
)

const (
	maxIdentityLen  = 256
	maxGroups       = 256
	maxAssertionLen = 16 << 10

	presetCloudflare = "cloudflare_access"
	// Cloudflare Access signs every request it lets through with this header.
	cfAssertionHeader = "Cf-Access-Jwt-Assertion"
	cfEmailHeader     = "Cf-Access-Authenticated-User-Email"
)

// TrustedHeadersConfig reads the signed-in user from headers set by a
// forward-auth proxy (Tailscale Serve, Cloudflare Access, oauth2-proxy,
// Authelia, Authentik). The headers are believed only on connections whose TCP
// peer is in TrustedProxies; forwarded-for headers are never consulted.
// Cloudflare also forwards requests Access did not authenticate, so the
// cloudflare_access preset ignores identity headers and verifies the signed
// Access JWT instead.
type TrustedHeadersConfig struct {
	// Preset fills the header names for a known proxy. Explicit fields win.
	Preset string `json:"preset,omitempty" yaml:"preset,omitempty"`
	// TrustedProxies lists the CIDRs of the proxies that connect to the UI server.
	TrustedProxies []string `json:"trusted_proxies" yaml:"trusted_proxies"`
	SubjectHeader  string   `json:"subject_header,omitempty" yaml:"subject_header,omitempty"`
	// EmailHeader is optional; when unset, an email-shaped subject is the email.
	EmailHeader string `json:"email_header,omitempty" yaml:"email_header,omitempty"`
	// GroupsHeader carries the user's groups, separated by GroupsSeparator
	// (default ",") or repeated on several header lines.
	GroupsHeader    string `json:"groups_header,omitempty" yaml:"groups_header,omitempty"`
	GroupsSeparator string `json:"groups_separator,omitempty" yaml:"groups_separator,omitempty"`
	// CloudflareTeamDomain (https://<team>.cloudflareaccess.com) and
	// CloudflareAudience (the Access application's AUD tag) are required by,
	// and only valid with, the cloudflare_access preset.
	CloudflareTeamDomain string `json:"cloudflare_team_domain,omitempty" yaml:"cloudflare_team_domain,omitempty"`
	CloudflareAudience   string `json:"cloudflare_audience,omitempty" yaml:"cloudflare_audience,omitempty"`
}

var presets = map[string]TrustedHeadersConfig{
	"tailscale":      {SubjectHeader: "Tailscale-User-Login", EmailHeader: "Tailscale-User-Login"},
	presetCloudflare: {},
	"oauth2_proxy":   {SubjectHeader: "X-Auth-Request-User", EmailHeader: "X-Auth-Request-Email", GroupsHeader: "X-Auth-Request-Groups"},
	"authelia":       {SubjectHeader: "Remote-User", EmailHeader: "Remote-Email", GroupsHeader: "Remote-Groups"},
	"authentik":      {SubjectHeader: "X-Authentik-Username", EmailHeader: "X-Authentik-Email", GroupsHeader: "X-Authentik-Groups", GroupsSeparator: "|"},
}

// RoleBinding grants Roles to a user matching any of its matchers. Emails
// match case-insensitively and, with OIDC, only when the IdP verified them.
// Claim and Values match an ID token claim (OIDC); Groups match the groups
// header (trusted headers).
type RoleBinding struct {
	Roles    []string `json:"roles" yaml:"roles"`
	Emails   []string `json:"emails,omitempty" yaml:"emails,omitempty"`
	Subjects []string `json:"subjects,omitempty" yaml:"subjects,omitempty"`
	Claim    string   `json:"claim,omitempty" yaml:"claim,omitempty"`
	Values   []string `json:"values,omitempty" yaml:"values,omitempty"`
	Groups   []string `json:"groups,omitempty" yaml:"groups,omitempty"`
}

// principal is a signed-in user and the roles bindings granted them.
type principal struct {
	Subject string
	Email   string
	Roles   []string
}

// identity is what an authentication mode knows about a user before bindings run.
type identity struct {
	subject string
	email   string // verified, or ""
	claim   func(name string) []string
	groups  []string
}

func (b *RoleBinding) matches(id identity) bool {
	if id.subject != "" && slices.Contains(b.Subjects, id.subject) {
		return true
	}
	if id.email != "" && slices.ContainsFunc(b.Emails, func(e string) bool { return asciiLower(e) == asciiLower(id.email) }) {
		return true
	}
	if b.Claim != "" && id.claim != nil && slices.ContainsFunc(id.claim(b.Claim), func(v string) bool { return slices.Contains(b.Values, v) }) {
		return true
	}
	return slices.ContainsFunc(id.groups, func(g string) bool { return slices.Contains(b.Groups, g) })
}

// rolesFor returns the roles every matching binding grants, most privileged first.
func (m *Middleware) rolesFor(id identity) []string {
	var roles []string
	for i := range m.bindings {
		if m.bindings[i].matches(id) {
			roles = append(roles, m.bindings[i].Roles...)
		}
	}
	return m.policy.Normalize(roles)
}

// compileBindings validates role_bindings and folds the admin allowlists into
// one more binding that grants admin.
// groups is whether the trusted proxy sends a groups header.
func compileBindings(cfg *Config, policy *adminrbac.Policy, oidc, groups bool) ([]RoleBinding, error) {
	bindings := slices.Clone(cfg.RoleBindings)
	for i := range bindings {
		if err := bindings[i].validate(policy, oidc, groups); err != nil {
			return nil, fmt.Errorf("auth: role_bindings[%d]: %w", i, err)
		}
	}
	legacy := RoleBinding{Roles: []string{adminrbac.RoleAdmin}, Emails: cfg.AllowedEmails, Subjects: cfg.AllowedSubjects}
	if cfg.AdminClaim != "" && len(cfg.AdminValues) > 0 {
		legacy.Claim, legacy.Values = cfg.AdminClaim, cfg.AdminValues
	}
	if len(legacy.Emails) > 0 || len(legacy.Subjects) > 0 || legacy.Claim != "" {
		bindings = append(bindings, legacy)
	}
	if len(bindings) == 0 {
		return nil, errors.New("auth: at least one of role_bindings, allowed_emails, allowed_subjects, or admin_claim + admin_values is required")
	}
	return bindings, nil
}

func (b *RoleBinding) validate(policy *adminrbac.Policy, oidc, groups bool) error {
	if len(b.Roles) == 0 {
		return errors.New("roles is required")
	}
	if i := slices.IndexFunc(b.Roles, func(r string) bool { return !policy.Has(r) }); i >= 0 {
		return fmt.Errorf("unknown role %q", b.Roles[i])
	}
	switch {
	case (b.Claim == "") != (len(b.Values) == 0):
		return errors.New("claim and values go together")
	case oidc && len(b.Groups) > 0:
		return errors.New("groups needs auth_mode: trusted_headers; use claim and values with OIDC")
	case !oidc && b.Claim != "":
		return errors.New("claim needs auth_mode: oidc; use groups with trusted headers")
	case !oidc && len(b.Groups) > 0 && !groups:
		return errors.New("groups needs trusted_headers.groups_header; this proxy sends no groups")
	case len(b.Emails) == 0 && len(b.Subjects) == 0 && b.Claim == "" && len(b.Groups) == 0:
		return errors.New("matches nobody; set emails, subjects, claim and values, or groups")
	}
	return nil
}

// trustedHeaders is a validated TrustedHeadersConfig.
type trustedHeaders struct {
	preset                      string
	proxies                     []netip.Prefix
	subject, email, groups, sep string
	// access verifies Cloudflare Access assertions; nil for other proxies.
	access *oidcutil.Verifier
}

func newTrustedHeaders(c *TrustedHeadersConfig) (*trustedHeaders, error) {
	if c == nil {
		return nil, errors.New("auth: auth_mode trusted_headers needs a trusted_headers block")
	}
	t := &trustedHeaders{preset: c.Preset, subject: c.SubjectHeader, email: c.EmailHeader, groups: c.GroupsHeader, sep: c.GroupsSeparator}
	if err := validateCloudflare(c); err != nil {
		return nil, err
	}
	if c.Preset != "" {
		p, ok := presets[c.Preset]
		if !ok {
			return nil, fmt.Errorf("auth: unknown trusted_headers.preset %q (want tailscale, cloudflare_access, oauth2_proxy, authelia or authentik)", c.Preset)
		}
		t.subject = cmp.Or(t.subject, p.SubjectHeader)
		t.email = cmp.Or(t.email, p.EmailHeader)
		t.groups = cmp.Or(t.groups, p.GroupsHeader)
		t.sep = cmp.Or(t.sep, p.GroupsSeparator)
	}
	t.sep = cmp.Or(t.sep, ",")
	if t.subject == "" && c.Preset != presetCloudflare {
		return nil, errors.New("auth: trusted_headers.subject_header is required (or set a preset)")
	}
	for _, h := range []string{t.subject, t.email, t.groups} {
		if h != "" && !httpguts.ValidHeaderFieldName(h) {
			return nil, fmt.Errorf("auth: trusted_headers: %q is not a valid header name", h)
		}
		if strings.HasPrefix(asciiLower(h), actorPrefix) {
			return nil, fmt.Errorf("auth: trusted_headers: %q is reserved for actor attribution", h)
		}
	}
	var err error
	t.proxies, err = parseProxies(c.TrustedProxies)
	return t, err
}

func parseProxies(cidrs []string) ([]netip.Prefix, error) {
	if len(cidrs) == 0 {
		return nil, errors.New("auth: trusted_headers.trusted_proxies is required: identity headers are believed only from these TCP peers")
	}
	out, err := netutil.ParseClientCIDRs(cidrs, true)
	if err != nil {
		return nil, fmt.Errorf("auth: trusted_proxies: %w", err)
	}
	return out, nil
}

func validateCloudflare(c *TrustedHeadersConfig) error {
	if c.Preset != presetCloudflare {
		if c.CloudflareTeamDomain != "" || c.CloudflareAudience != "" {
			return errors.New("auth: trusted_headers.cloudflare_team_domain and cloudflare_audience need preset: cloudflare_access")
		}
		return nil
	}
	switch {
	case strings.TrimSpace(c.CloudflareTeamDomain) == "" || strings.TrimSpace(c.CloudflareAudience) == "":
		return errors.New("auth: preset cloudflare_access needs trusted_headers.cloudflare_team_domain and cloudflare_audience to verify the signed Access JWT")
	case c.SubjectHeader != "" || c.EmailHeader != "" || c.GroupsHeader != "" || c.GroupsSeparator != "":
		return errors.New("auth: preset cloudflare_access reads the user from the signed Access JWT; remove subject_header, email_header, groups_header and groups_separator")
	}
	if !isOrigin(c.CloudflareTeamDomain) {
		return fmt.Errorf("auth: trusted_headers.cloudflare_team_domain %q must be https://<team>.cloudflareaccess.com", c.CloudflareTeamDomain)
	}
	return nil
}

// isOrigin reports whether raw is a bare https origin.
func isOrigin(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && u.Scheme == "https" && u.Host != "" && strings.Trim(u.Path, "/") == "" && u.RawQuery == "" && u.User == nil
}

// newAccessVerifier verifies Access JWTs against the team's published keys,
// requiring the team domain as issuer and the application's AUD tag.
func newAccessVerifier(c *TrustedHeadersConfig, client *http.Client, log *slog.Logger) (*oidcutil.Verifier, error) {
	issuer := strings.TrimRight(strings.TrimSpace(c.CloudflareTeamDomain), "/")
	return oidcutil.NewVerifier(oidcutil.IssuerConfig{
		Issuer:   issuer,
		Audience: strings.TrimSpace(c.CloudflareAudience),
	}, client, oidcutil.WithLogger(log), oidcutil.WithJWKSURL(issuer+"/cdn-cgi/access/certs"))
}

// fromProxy reports whether the TCP peer is a trusted proxy.
func (t *trustedHeaders) fromProxy(ctx *fasthttp.RequestCtx) bool {
	a, ok := ctx.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	peer := a.AddrPort().Addr().Unmap().WithZone("")
	return slices.ContainsFunc(t.proxies, func(p netip.Prefix) bool { return p.Contains(peer) })
}

// read returns the identity in the proxy's headers and removes them, so they
// never reach the upstream. A missing user is the zero identity; an error means
// a Cloudflare Access assertion failed verification.
func (t *trustedHeaders) read(h *fasthttp.RequestHeader) (identity, error) {
	if t.access != nil {
		return t.readAccess(h)
	}
	id := identity{subject: headerValue(h, t.subject)}
	// The subject stands in for the email only when no email header is
	// configured: a missing email header must not let a username shaped like
	// an email match an email binding.
	if t.email != "" {
		id.email = headerValue(h, t.email)
	} else {
		id.email = id.subject
	}
	if !strings.Contains(id.email, "@") {
		id.email = ""
	}
	if t.groups != "" {
		for _, line := range h.PeekAll(t.groups) {
			for g := range strings.SplitSeq(string(line), t.sep) {
				if g = strings.TrimSpace(g); g != "" && len(id.groups) < maxGroups {
					id.groups = append(id.groups, g)
				}
			}
		}
	}
	for _, name := range []string{t.subject, t.email, t.groups} {
		if name != "" {
			h.Del(name)
		}
	}
	return id, nil
}

func (t *trustedHeaders) readAccess(h *fasthttp.RequestHeader) (identity, error) {
	all := h.PeekAll(cfAssertionHeader)
	var raw string
	if len(all) == 1 && len(all[0]) <= maxAssertionLen {
		raw = string(all[0])
	}
	h.Del(cfAssertionHeader)
	h.Del(cfEmailHeader)
	switch {
	case len(all) == 0:
		return identity{}, nil
	case raw == "":
		return identity{}, errors.New("repeated or oversized assertion")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	claims, err := t.access.Verify(ctx, raw)
	if err != nil {
		return identity{}, err
	}
	id := identity{subject: cleanIdentity(claims.Subject), email: cleanIdentity(claims.Email)}
	if !strings.Contains(id.email, "@") {
		id.email = ""
	}
	return id, nil
}

// headerValue returns a header's single value, or "" when it is repeated or
// cleanIdentity refuses it.
func headerValue(h *fasthttp.RequestHeader, name string) string {
	all := h.PeekAll(name)
	if len(all) != 1 {
		return ""
	}
	return cleanIdentity(string(all[0]))
}

// cleanIdentity trims s, or returns "" when it is too long or not printable UTF-8.
func cleanIdentity(s string) string {
	if len(s) > maxIdentityLen || !utf8.ValidString(s) {
		return ""
	}
	v := strings.TrimSpace(s)
	if strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return ""
	}
	return v
}
