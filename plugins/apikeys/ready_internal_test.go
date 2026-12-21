package apikeys

import (
	"testing"
	"time"
)

func TestReady_StaleReplica(t *testing.T) {
	t.Parallel()
	p := &Plugin{}
	if err := p.Ready(t.Context()); err != nil {
		t.Fatalf("no replica: %v", err)
	}
	p.repl = &replicator{staleAfter: time.Minute}
	if err := p.Ready(t.Context()); err == nil || err.Error() != "key_cache_stale" {
		t.Fatalf("never synced: %v", err)
	}
	p.repl.lastSync.Store(new(time.Now()))
	if err := p.Ready(t.Context()); err != nil {
		t.Fatalf("fresh replica: %v", err)
	}
}
