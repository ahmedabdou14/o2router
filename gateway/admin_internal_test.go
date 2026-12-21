package gateway

import (
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/configstore"
	"github.com/valyala/fasthttp"
)

func TestAdminListenOverride(t *testing.T) {
	t.Parallel()
	if adminListenOverride(&AdminAPIConfig{Listen: "127.0.0.1:9000"}, "") != nil {
		t.Fatal("an empty override must leave admin_api as configured")
	}
	got := adminListenOverride(&AdminAPIConfig{Listen: "127.0.0.1:9000", BifrostMCP: true}, "127.0.0.1:9100")
	if !got.Enabled || got.Listen != "127.0.0.1:9100" || !got.BifrostMCP {
		t.Fatalf("override: %+v", got)
	}
	if got := adminListenOverride(nil, "127.0.0.1:9100"); !got.Enabled || got.Listen != "127.0.0.1:9100" {
		t.Fatalf("override without admin_api: %+v", got)
	}
}

func TestAdminBind_RoutesByLocalAddress(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	conn := func(ip string, port int) *fasthttp.RequestCtx {
		var ctx fasthttp.RequestCtx
		ctx.Init2(fakeConn{local: &net.TCPAddr{IP: net.ParseIP(ip), Port: port}}, nil, false)
		return &ctx
	}

	loop, err := newAdminBind(&AdminAPIConfig{Enabled: true}, "0.0.0.0", 8080, log)
	if err != nil {
		t.Fatal(err)
	}
	if !loop.isAdminConn(conn("127.0.0.1", 8081)) {
		t.Error("loopback admin port must take the admin chain")
	}
	if loop.isAdminConn(conn("127.0.0.1", 8080)) || loop.isAdminConn(conn("10.0.0.5", 8081)) {
		t.Error("public port, or the admin port on another address, must take the public chain")
	}
	var unset fasthttp.RequestCtx
	if loop.isAdminConn(&unset) {
		t.Error("a request without a local address must take the public chain")
	}

	wild, err := newAdminBind(&AdminAPIConfig{Enabled: true, Listen: ":9091", AllowNonLoopback: true}, "127.0.0.1", 8080, log)
	if err != nil {
		t.Fatal(err)
	}
	if !wild.isAdminConn(conn("10.0.0.5", 9091)) {
		t.Error("a wildcard admin bind takes its port on every address")
	}

	// Distinct addresses may share a port.
	if _, err := newAdminBind(&AdminAPIConfig{Enabled: true, Listen: "127.0.0.2:8080"}, "127.0.0.1", 8080, log); err != nil {
		t.Errorf("distinct addresses on one port: %v", err)
	}
}

type fakeConn struct {
	net.Conn
	local net.Addr
}

func (c fakeConn) LocalAddr() net.Addr  { return c.local }
func (c fakeConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000} }

func TestAuditLog_DrainsBifrostChanges(t *testing.T) {
	t.Parallel()
	a := newAuditLog(slog.New(slog.DiscardHandler), nil)
	h := a.wrap(func(ctx *fasthttp.RequestCtx) {
		ctx.SetUserValue(schemas.BifrostContextKeySessionToken, "session-secret")
		ctx.SetUserValue(configstore.AuditChangesUserValueKey, []configstore.AuditChange{
			{EventName: "provider.updated", TargetType: "provider", TargetID: "openai", After: []byte(`{"weight":2}`)},
			{EventName: "key.created", TargetType: "key", TargetID: "k1"},
		})
		ctx.SetStatusCode(fasthttp.StatusOK)
	})

	var ctx fasthttp.RequestCtx
	ctx.Request.Header.SetMethod(fasthttp.MethodPut)
	ctx.Request.SetRequestURI("/api/providers/openai")
	ctx.Request.Header.Set(actorSubHeader, strings.Repeat("a", 1000))
	ctx.Request.Header.Set(actorRolesHeader, "auditor, operator,,"+strings.Repeat("r,", 40))
	h(&ctx)

	entries, total := a.list(auditListLimit)
	if total != 2 || len(entries) != 2 {
		t.Fatalf("entries: %d total %d, want 2", len(entries), total)
	}
	if entries[0].EventName != "key.created" || entries[1].EventName != "provider.updated" || string(entries[1].After) != `{"weight":2}` {
		t.Fatalf("entries newest first with changes: %+v", entries)
	}
	if len(entries[0].ActorSub) != maxActorLen {
		t.Errorf("actor header must be capped at %d bytes, got %d", maxActorLen, len(entries[0].ActorSub))
	}
	if roles := entries[0].ActorRoles; len(roles) != maxActorRoles || roles[0] != "auditor" || roles[1] != "operator" {
		t.Errorf("actor roles must be split, trimmed and capped at %d: %q", maxActorRoles, roles)
	}
	if roles := actorRoles([]byte("auditor\r\nlevel=admin,\x00viewer")); len(roles) != 2 || roles[0] != "auditorlevel=admin" || roles[1] != "viewer" {
		t.Errorf("control characters must be stripped from actor roles: %q", roles)
	}
	if c := entries[0].Credential; c == "" || c == "session:session-secret" || len(c) != len("session:")+12 {
		t.Errorf("session credential must be a fingerprint, got %q", c)
	}
}

func TestAuditLog_RingIsBounded(t *testing.T) {
	t.Parallel()
	a := newAuditLog(slog.New(slog.DiscardHandler), nil)
	for range auditRingSize + 5 {
		a.add(t.Context(), AuditEntry{EventName: "x"})
	}
	entries, total := a.list(auditRingSize * 2)
	if len(entries) != auditRingSize || total != auditRingSize+5 || entries[0].ID != auditRingSize+5 {
		t.Fatalf("ring: %d entries, total %d, newest %d", len(entries), total, entries[0].ID)
	}
}

func TestAuditLog_ReadAttribution(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		method, path  string
		optIn, bypass bool
		want          int64
	}{
		{"HEAD", "/api/providers", true, false, 1},
		{"GET", "/api/o2router/audit", true, false, 1},
		{"GET", "/api/providers", false, false, 0},
		{"GET", "/api/providers", true, true, 0},
		{"GET", "/livez", true, false, 0},
		{"OPTIONS", "/api/providers", true, false, 0},
	} {
		a := newAuditLog(slog.New(slog.DiscardHandler), nil)
		a.auditReads = tc.optIn
		h := a.wrap(func(ctx *fasthttp.RequestCtx) {
			if tc.bypass {
				ctx.SetUserValue(schemas.BifrostContextKeyAuthBypassed, true)
			} else {
				ctx.SetUserValue(schemas.BifrostContextKeySessionToken, "session-secret")
				ctx.SetUserValue(adminUserIDKey, "verified-user")
			}
		})
		var ctx fasthttp.RequestCtx
		ctx.Request.Header.SetMethod(tc.method)
		ctx.Request.SetRequestURI(tc.path)
		ctx.Request.Header.Set(actorSubHeader, "claimed-user")
		h(&ctx)
		entries, total := a.list(auditListLimit)
		if total != tc.want {
			t.Errorf("%+v: got %d audit entries", tc, total)
		} else if total != 0 && (entries[0].Principal != "verified-user" || entries[0].ActorSub != "claimed-user") {
			t.Errorf("%+v: verified principal and claimed actor mixed: %+v", tc, entries[0])
		}
	}
}

func TestAuditLog_SkipsUnauthenticatedWrites(t *testing.T) {
	t.Parallel()
	a := newAuditLog(slog.New(slog.DiscardHandler), nil)
	h := a.wrap(func(ctx *fasthttp.RequestCtx) { ctx.SetStatusCode(fasthttp.StatusUnauthorized) })
	var ctx fasthttp.RequestCtx
	ctx.Request.Header.SetMethod(fasthttp.MethodPost)
	ctx.Request.SetRequestURI("/api/providers")
	ctx.Request.Header.Set(actorSubHeader, "spoofed")
	h(&ctx)
	if _, total := a.list(auditListLimit); total != 0 {
		t.Fatalf("an unauthenticated write must not be recorded, got %d entries", total)
	}
}
