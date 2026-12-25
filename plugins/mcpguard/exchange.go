package mcpguard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"golang.org/x/net/http/httpguts"

	"github.com/ahmedabdou14/o2router/internal/identity"
)

const (
	defaultExchangeTimeout = 5 * time.Second
	defaultMaxCallRouteTTL = 5 * time.Minute
	callRouteTTLSlack      = 30 * time.Second

	errCodeTokenExchangeFailed = "mcp_token_exchange_failed" //nolint:gosec // error code identifier, not a credential
)

// CallerIdentity is the public, secret-free identity resolved for an MCP call.
type CallerIdentity struct {
	VirtualKeyID         string
	VirtualKeyName       string
	TeamID               string
	CustomerID           string
	UserID               string
	UserEmail            string
	ClientIP             string
	ClientCertThumbprint string
}

// CallAuthRequest describes a single authorized MCP call for per-call
// credential minting or token exchange.
type CallAuthRequest struct {
	ClientName string
	// TargetURL is the sanitized upstream MCP target (scheme, host, and path
	// only; userinfo, query parameters, and fragments are stripped).
	TargetURL   string
	RequestType string
	ToolName    string
	PromptName  string
	ResourceURI string
	Caller      CallerIdentity
}

// CallCredentials holds per-call outbound HTTP headers injected exclusively
// for the single ephemeral upstream MCP connection associated with a
// CallAuthRequest.
type CallCredentials struct {
	// Headers maps outbound HTTP header names to values injected on the single
	// upstream MCP call (for example Authorization). At least one valid header
	// must be returned; empty maps fail closed. Values are never logged and
	// never shared across calls or tenants.
	Headers map[string]string
	// TTL optionally caps how long the per-call relay route remains valid.
	// Zero or values larger than the call deadline use the call ceiling.
	TTL time.Duration
	// Cleanup is an optional idempotent teardown callback invoked once when
	// the call completes, cancels, expires, fails exchange validation, or the
	// relay closes.
	Cleanup func()
}

// TokenExchanger mints or exchanges scoped per-call credentials for an
// authorized upstream MCP call. Implementations must fail closed by returning
// a non-nil error whenever credentials cannot be produced and must not cache
// credentials across callers or tenants.
type TokenExchanger interface {
	Exchange(ctx context.Context, req CallAuthRequest) (CallCredentials, error)
}

// TokenExchangerFunc adapts a function to TokenExchanger.
type TokenExchangerFunc func(ctx context.Context, req CallAuthRequest) (CallCredentials, error)

// Exchange invokes f(ctx, req).
func (f TokenExchangerFunc) Exchange(ctx context.Context, req CallAuthRequest) (CallCredentials, error) {
	return f(ctx, req)
}

func callerIdentityFromContext(ctx *schemas.BifrostContext, id identity.Info) CallerIdentity {
	caller := CallerIdentity{
		VirtualKeyID:   id.VirtualKeyID,
		VirtualKeyName: id.VirtualKeyName,
		TeamID:         id.TeamID,
		CustomerID:     id.CustomerID,
		UserID:         id.UserID,
		UserEmail:      id.UserEmail,
	}
	if addr, ok := identity.ClientIP(ctx); ok {
		caller.ClientIP = addr.String()
	}
	if thumb, ok := identity.ClientCertThumbprint(ctx); ok {
		caller.ClientCertThumbprint = thumb
	}
	return caller
}

// sanitizeTargetURL strips userinfo, query parameters, and fragments so URL
// credentials (such as ?api_key=) are never sent to an STS as resource.
func sanitizeTargetURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

func sanitizeResourceURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return trimmed
	}
	return sanitizeTargetURL(u)
}

func classifyExchangeError(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "exchange_error"
	}
}

func validateInjectedHeaders(raw map[string]string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, errors.New("mcpguard: token exchanger returned no headers")
	}
	out := make(map[string]string, len(raw))
	seenLower := make(map[string]struct{}, len(raw))
	for k, v := range raw {
		name := strings.TrimSpace(k)
		if name == "" || !httpguts.ValidHeaderFieldName(name) {
			return nil, errors.New("mcpguard: invalid injected header name")
		}
		lower := strings.ToLower(name)
		if isForbiddenInjectedHeader(lower) {
			return nil, fmt.Errorf("mcpguard: injected header %q is not allowed", name)
		}
		if _, dup := seenLower[lower]; dup {
			return nil, fmt.Errorf("mcpguard: duplicate injected header %q", name)
		}
		seenLower[lower] = struct{}{}
		if !validHeaderValue(v) {
			return nil, fmt.Errorf("mcpguard: invalid value for injected header %q", name)
		}
		out[http.CanonicalHeaderKey(name)] = v
	}
	return out, nil
}

func validHeaderValue(v string) bool {
	return !strings.ContainsAny(v, "\r\n\x00") && httpguts.ValidHeaderFieldValue(v)
}

func isForbiddenInjectedHeader(lower string) bool {
	switch lower {
	case "host", "content-length", "transfer-encoding", "connection",
		"keep-alive", "proxy-connection", "te", "trailer", "upgrade":
		return true
	default:
		return false
	}
}

func isCallerAuthHeader(lower string) bool {
	switch lower {
	case "authorization", "proxy-authorization", "cookie":
		return true
	default:
		return false
	}
}

func hasAnyCallerAuthHeader(headers map[string]string) bool {
	for k, v := range headers {
		if isCallerAuthHeader(strings.ToLower(strings.TrimSpace(k))) && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// stripMCPExtraAuthHeaders removes caller auth headers from a clone of
// BifrostContextKeyMCPExtraHeaders without mutating any parent map.
func stripMCPExtraAuthHeaders(ctx *schemas.BifrostContext) {
	if ctx == nil {
		return
	}
	existing, ok := ctx.Value(schemas.BifrostContextKeyMCPExtraHeaders).(map[string][]string)
	if !ok || len(existing) == 0 {
		return
	}
	cleaned := make(map[string][]string, len(existing))
	changed := false
	for k, vals := range existing {
		if isCallerAuthHeader(strings.ToLower(strings.TrimSpace(k))) {
			changed = true
			continue
		}
		cleaned[k] = append([]string(nil), vals...)
	}
	if changed {
		ctx.SetValue(schemas.BifrostContextKeyMCPExtraHeaders, cleaned)
	}
}
