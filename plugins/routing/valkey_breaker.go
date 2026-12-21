package routing

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/redis/go-redis/v9"

	"github.com/ahmedabdou14/o2router/internal/valkey"
)

const (
	defaultValkeyPrefix  = "inland:cb:"
	defaultSyncInterval  = 2 * time.Second
	defaultValkeyTimeout = 250 * time.Millisecond
	valkeyPublishBuffer  = 256
	valkeyMaxSyncedKeys  = 4096
)

// OpenBreakerEntry represents one remotely opened circuit breaker and its remaining TTL.
type OpenBreakerEntry struct {
	Provider  schemas.ModelProvider
	Model     string
	Remaining time.Duration
}

// BreakerStore persists and queries cluster-shared circuit breaker states across replicas.
type BreakerStore interface {
	SetOpen(ctx context.Context, provider schemas.ModelProvider, model string, ttl time.Duration) error
	SetClosed(ctx context.Context, provider schemas.ModelProvider, model string) error
	ListOpen(ctx context.Context) (entries []OpenBreakerEntry, truncated bool, err error)
	Close() error
}

// ValkeyBreakerStore implements BreakerStore over Valkey: one expiring key per
// open breaker, named in an index set so a poll reads only open breakers.
// The index and its keys share one hash tag, so on Valkey Cluster they live in
// one slot and every update is one MULTI.
type ValkeyBreakerStore struct {
	rdb       redis.UniversalClient
	index     string
	ownClient bool
	maxKeys   int
}

var _ BreakerStore = (*ValkeyBreakerStore)(nil)

// NewValkeyBreakerStore dials rawURL with a fast-failing client and returns a BreakerStore.
func NewValkeyBreakerStore(rawURL, prefix string, timeout time.Duration) (*ValkeyBreakerStore, error) {
	if timeout <= 0 {
		timeout = defaultValkeyTimeout
	}
	rdb, err := valkey.Dial(rawURL, valkey.Options{Timeout: timeout, NoRetry: true})
	if err != nil {
		return nil, fmt.Errorf("routing: circuit_breaker.valkey_url: %w", err)
	}
	return NewValkeyBreakerStoreFromClient(rdb, prefix, true), nil
}

// NewValkeyBreakerStoreFromClient wraps an existing go-redis client as a BreakerStore.
func NewValkeyBreakerStoreFromClient(rdb redis.UniversalClient, prefix string, ownClient bool) *ValkeyBreakerStore {
	if prefix == "" {
		prefix = defaultValkeyPrefix
	}
	return &ValkeyBreakerStore{
		rdb:       rdb,
		index:     prefix + "{open}",
		ownClient: ownClient,
		maxKeys:   valkeyMaxSyncedKeys,
	}
}

func (s *ValkeyBreakerStore) key(member string) string { return s.index + ":" + member }

func breakerMember(provider schemas.ModelProvider, model string) string {
	return string(provider) + "/" + model
}

// SetOpen marks the breaker open for ttl and indexes it.
func (s *ValkeyBreakerStore) SetOpen(ctx context.Context, provider schemas.ModelProvider, model string, ttl time.Duration) error {
	if provider == "" || model == "" || ttl <= 0 {
		return nil
	}
	m := breakerMember(provider, model)
	_, err := s.rdb.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.Set(ctx, s.key(m), "open", max(ttl, time.Millisecond))
		p.SAdd(ctx, s.index, m)
		return nil
	})
	return err
}

// SetClosed removes the breaker so peer replicas observe recovery promptly.
func (s *ValkeyBreakerStore) SetClosed(ctx context.Context, provider schemas.ModelProvider, model string) error {
	if provider == "" || model == "" {
		return nil
	}
	m := breakerMember(provider, model)
	_, err := s.rdb.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.Del(ctx, s.key(m))
		p.SRem(ctx, s.index, m)
		return nil
	})
	return err
}

// ListOpen returns the indexed breakers that are still open with their
// remaining TTLs, and drops those whose key expired from the index.
// truncated is true when the index held more than the cap.
func (s *ValkeyBreakerStore) ListOpen(ctx context.Context) ([]OpenBreakerEntry, bool, error) {
	members, err := s.rdb.SMembers(ctx, s.index).Result()
	if err != nil || len(members) == 0 {
		return nil, false, err
	}
	truncated := len(members) > s.maxKeys
	if truncated {
		members = members[:s.maxKeys]
	}
	pipe := s.rdb.Pipeline()
	ttls := make([]*redis.DurationCmd, len(members))
	for i, m := range members {
		ttls[i] = pipe.PTTL(ctx, s.key(m))
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return nil, false, err
	}

	entries := make([]OpenBreakerEntry, 0, len(members))
	var expired []string
	for i, m := range members {
		rem := ttls[i].Val()
		if rem == -2 { // no such key
			expired = append(expired, m)
			continue
		}
		prov, model, ok := strings.Cut(m, "/")
		if rem <= 0 || !ok || prov == "" || model == "" {
			continue
		}
		entries = append(entries, OpenBreakerEntry{Provider: schemas.ModelProvider(prov), Model: model, Remaining: rem})
	}
	if len(expired) > 0 {
		s.prune(ctx, expired)
	}
	return entries, truncated, nil
}

// prune drops expired members from the index. WATCH aborts the SREM when a
// peer opens one of them again meanwhile, so the index never loses a live key.
func (s *ValkeyBreakerStore) prune(ctx context.Context, members []string) {
	keys := make([]string, len(members))
	ms := make([]any, len(members))
	for i, m := range members {
		keys[i], ms[i] = s.key(m), m
	}
	_ = s.rdb.Watch(ctx, func(tx *redis.Tx) error {
		if n, err := tx.Exists(ctx, keys...).Result(); err != nil || n > 0 {
			return err
		}
		_, err := tx.TxPipelined(ctx, func(p redis.Pipeliner) error {
			p.SRem(ctx, s.index, ms...)
			return nil
		})
		return err
	}, keys...)
}

// Close closes the underlying Valkey client when owned by this store.
func (s *ValkeyBreakerStore) Close() error {
	if s.ownClient && s.rdb != nil {
		return s.rdb.Close()
	}
	return nil
}

type breakerEvent struct {
	provider schemas.ModelProvider
	model    string
	state    BreakerState
	cooldown time.Duration
}

type breakerSyncer struct {
	store        BreakerStore
	tracker      *Tracker
	syncInterval time.Duration
	timeout      time.Duration
	log          *slog.Logger

	publishCh chan breakerEvent
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	closed    atomic.Bool
	errors    atomic.Int64
}

func newBreakerSyncer(store BreakerStore, tracker *Tracker, syncInterval, timeout time.Duration, log *slog.Logger) *breakerSyncer {
	if syncInterval <= 0 {
		syncInterval = defaultSyncInterval
	}
	if timeout <= 0 {
		timeout = defaultValkeyTimeout
	}
	if log == nil {
		log = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &breakerSyncer{
		store:        store,
		tracker:      tracker,
		syncInterval: syncInterval,
		timeout:      timeout,
		log:          log,
		publishCh:    make(chan breakerEvent, valkeyPublishBuffer),
		cancel:       cancel,
	}
	tracker.SetTransitionHook(s.enqueue)
	s.wg.Add(1)
	go s.loop(ctx)
	return s
}

func (s *breakerSyncer) enqueue(provider schemas.ModelProvider, model string, state BreakerState, cooldown time.Duration) {
	if s.closed.Load() {
		return
	}
	ev := breakerEvent{
		provider: provider,
		model:    model,
		state:    state,
		cooldown: cooldown,
	}
	select {
	case s.publishCh <- ev:
	default:
		s.errors.Add(1)
	}
}

func (s *breakerSyncer) loop(ctx context.Context) {
	defer s.wg.Done()
	s.syncOnce(ctx)

	ticker := time.NewTicker(s.syncInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-s.publishCh:
			s.publishOne(ctx, ev)
		case <-ticker.C:
			s.syncOnce(ctx)
		}
	}
}

func (s *breakerSyncer) publishOne(ctx context.Context, ev breakerEvent) {
	callCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	var err error
	switch ev.state {
	case StateOpen:
		err = s.store.SetOpen(callCtx, ev.provider, ev.model, ev.cooldown)
	case StateClosed:
		err = s.store.SetClosed(callCtx, ev.provider, ev.model)
	case StateHalfOpen:
		return
	}
	if err != nil && ctx.Err() == nil {
		s.errors.Add(1)
		s.log.Debug("routing: shared breaker publish failed",
			"provider", string(ev.provider), "model", ev.model, "state", string(ev.state), "error", err)
	}
}

func (s *breakerSyncer) syncOnce(ctx context.Context) {
	callCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	entries, truncated, err := s.store.ListOpen(callCtx)
	if err != nil {
		if ctx.Err() == nil {
			s.errors.Add(1)
			s.log.Debug("routing: shared breaker poll failed", "error", err)
		}
		return
	}
	if truncated {
		s.log.Debug("routing: shared breaker index truncated; keeping existing remote open states", "entries", len(entries))
	}
	s.tracker.ApplyRemoteOpen(entries, truncated)
}

func (s *breakerSyncer) ErrorsTotal() int64 { return s.errors.Load() }

func (s *breakerSyncer) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.tracker.SetTransitionHook(nil)
		s.cancel()
		s.wg.Wait()
		if s.store != nil {
			closeErr = s.store.Close()
		}
	})
	return closeErr
}
