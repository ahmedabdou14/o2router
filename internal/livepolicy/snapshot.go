// Package livepolicy carries a single published policy revision from the HTTP
// listener into Bifrost's transport, inference and streaming contexts.
package livepolicy

import (
	"context"
	"sync/atomic"
	"time"
)

type contextKey struct{}

// Key is a private-type request context key, never an HTTP header.
var Key contextKey

type Metadata struct {
	Hash     string    `json:"hash"`
	LoadedAt time.Time `json:"loaded_at"`
}

type Snapshot struct {
	Metadata Metadata
	parts    map[string]any
}

// Publisher has a single serialized writer. Neither the map nor its compiled
// parts may be mutated after publication.
type Publisher struct {
	current atomic.Pointer[Snapshot]
}

func (p *Publisher) Publish(hash string, parts map[string]any) {
	p.current.Store(&Snapshot{Metadata: Metadata{hash, time.Now().UTC()}, parts: parts})
}

func (p *Publisher) Current() *Snapshot { return p.current.Load() }

// Lookup returns the compiled part stored under name.
func (s *Snapshot) Lookup(name string) (any, bool) {
	if s == nil {
		return nil, false
	}
	v, ok := s.parts[name]
	return v, ok
}

func Part[T any](s *Snapshot, name string, fallback T) T {
	part, _ := s.Lookup(name)
	if v, ok := part.(T); ok {
		return v
	}
	return fallback
}

// SectionKey names the part of a plugin.PolicyCompiler. The prefix keeps a
// section from replacing a built-in part of the same name, such as "edge".
func SectionKey(section string) string { return "plugins." + section }

func From(ctx context.Context) *Snapshot {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(Key).(*Snapshot)
	return s
}

// Compiler prepares the module's portion of a revision without changing live state.
type Compiler interface {
	CompilePolicy(ctx context.Context, raw any) (any, error)
}
