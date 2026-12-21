package gateway_test

import (
	"log/slog"
	"regexp"
	"testing"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/testkit"
)

var (
	catchAllParam = regexp.MustCompile(`\{[^}]+:\*\}`)
	param         = regexp.MustCompile(`\{[^}]+\}`)
)

// TestRouteInventory_ListenerDecisionsMatchClassification sends a sample path for
// every registered route through each listener's edge middleware and checks it is served
// exactly when its class says so. It exercises the route
// table's matching against Bifrost's real templates and precedence.
func TestRouteInventory_ListenerDecisionsMatchClassification(t *testing.T) {
	routes := testkit.Start(t, nil, adminOn).Gateway.Server().Router.List()
	surfaces := map[string]struct {
		surface edge.Surface
		serves  func(edge.Class) bool
	}{
		"public": {edge.Surface{Routes: routes}, func(c edge.Class) bool {
			return c == edge.ClassPublic || c == edge.ClassProbe
		}},
		"admin": {edge.Surface{Admin: true, Routes: routes}, func(c edge.Class) bool {
			return c == edge.ClassAdmin || c == edge.ClassProbe
		}},
		"admin with bifrost_mcp": {edge.Surface{Admin: true, BifrostMCP: true, Routes: routes}, func(c edge.Class) bool {
			return c == edge.ClassAdmin || c == edge.ClassProbe || c == edge.ClassAdminMCP
		}},
	}
	for name, s := range surfaces {
		m, err := edge.NewForSurface(edge.Config{}, s.surface, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		h := m.Wrap(func(ctx *fasthttp.RequestCtx) { ctx.SetStatusCode(fasthttp.StatusOK) })
		for method, paths := range routes {
			for _, p := range paths {
				sample := param.ReplaceAllString(catchAllParam.ReplaceAllString(p, "s4mple/s4mple"), "s4mple")
				var ctx fasthttp.RequestCtx
				ctx.Request.Header.SetMethod(method)
				ctx.Request.SetRequestURI(sample)
				h(&ctx)
				served := ctx.Response.StatusCode() == fasthttp.StatusOK
				if class, _ := edge.Classify(method, p); served != s.serves(class) {
					t.Errorf("%s: %s %s (sample %s) served=%v", name, method, p, sample, served)
				}
			}
		}
	}
}
