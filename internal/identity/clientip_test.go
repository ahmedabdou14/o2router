package identity_test

import (
	"context"
	"net/netip"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/clientip"
	"github.com/ahmedabdou14/o2router/internal/identity"
)

func TestClientIP(t *testing.T) {
	t.Parallel()

	if _, ok := identity.ClientIP(nil); ok {
		t.Fatal("nil context must not yield a client IP")
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	if _, ok := identity.ClientIP(ctx); ok {
		t.Fatal("unset client IP must not be reported")
	}
	want := netip.MustParseAddr("203.0.113.7")
	ctx.SetValue(clientip.Key, want)
	if got, ok := identity.ClientIP(ctx); !ok || got != want {
		t.Fatalf("ClientIP = %v, %v; want %v, true", got, ok, want)
	}
	ctx.SetValue("o2router_client_ip", netip.MustParseAddr("198.51.100.1"))
	if got, _ := identity.ClientIP(ctx); got != want {
		t.Fatalf("string key must not shadow the typed key, got %v", got)
	}
}
