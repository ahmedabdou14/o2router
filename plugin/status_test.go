package plugin_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/ahmedabdou14/o2router/plugin"
)

func TestReadiness_AllChecksMustPass(t *testing.T) {
	t.Parallel()
	var none *plugin.StatusRegistry
	if ok, failed := none.Readiness(t.Context()); !ok || failed != nil {
		t.Fatalf("nil registry: ready=%v failed=%v", ok, failed)
	}

	r := plugin.NewStatusRegistry()
	if ok, failed := r.Readiness(context.Background()); !ok || failed != nil {
		t.Fatalf("empty registry: ready=%v failed=%v", ok, failed)
	}
	r.RegisterReady("gateway", func(context.Context) error { return nil })
	r.RegisterReady("limits", func(context.Context) error {
		return fmt.Errorf("private backend address: %w", plugin.NotReadyError("valkey_unavailable"))
	})
	r.RegisterReady("custom", func(context.Context) error { return errors.New("private backend credentials") })
	ok, failed := r.Readiness(t.Context())
	if ok || len(failed) != 2 || failed["limits"] != "valkey_unavailable" || failed["custom"] != "unavailable" {
		t.Fatalf("readiness: ok=%v failed=%v", ok, failed)
	}
	r.RegisterReady("limits", nil)
	r.RegisterReady("custom", nil)
	if ok, failed := r.Readiness(t.Context()); !ok || failed != nil {
		t.Fatalf("after removal: ready=%v failed=%v", ok, failed)
	}
}
