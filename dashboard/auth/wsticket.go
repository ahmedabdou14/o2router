package auth

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/ahmedabdou14/o2router/internal/valkey"
)

const (
	// wsTicketTTL matches the upstream's own ticket lifetime.
	wsTicketTTL = 30 * time.Second
	// maxConsumedTickets bounds the per-process record of used tickets. Past
	// it a ticket is refused rather than accepted without a replay check.
	maxConsumedTickets = 100_000
	replayTimeout      = 2 * time.Second
	replayKeyPrefix    = "o2router:ui:ws-ticket:"
)

// WebSocket ticket modes reported in Status.
const (
	// TicketsStateless seals tickets with cookie_secret, so every UI server that
	// shares it accepts them; each process refuses a replay it has seen.
	TicketsStateless = "stateless"
	// TicketsStatelessValkey also records used tickets in Valkey, so a ticket
	// opens /ws once across every UI server.
	TicketsStatelessValkey = "stateless_valkey"
	// TicketsPerNode seals tickets with a key made at startup: trusted headers
	// without cookie_secret. Only the UI server that issued one accepts it.
	TicketsPerNode = "per_node"
)

var (
	errTicketStore    = errors.New("auth: WebSocket ticket replay store unavailable")
	errTooManyTickets = errors.New("auth: too many WebSocket tickets in flight")
)

type wsTicketPayload struct {
	Subject   string    `json:"sub"`
	ID        string    `json:"jti"`
	ExpiresAt time.Time `json:"exp"`
}

// replayStore records that a ticket ID was used. use reports false when it
// already was; an error means the store could not answer.
type replayStore interface {
	use(ctx context.Context, id string, ttl time.Duration, now time.Time) (bool, error)
	close() error
}

// wsTickets issues and checks single-use WebSocket tickets bound to the
// signed-in subject. A ticket is the sealed {sub, jti, exp}, so no UI server
// needs to remember the tickets it issued, only the ones it accepted.
type wsTickets struct {
	cipher *cookieCipher
	replay replayStore
	mode   string
}

// newWSTickets seals with secret, or with a random key when secret is empty.
// A valkeyURL records used tickets in Valkey instead of this process.
func newWSTickets(secret, valkeyURL string) (*wsTickets, error) {
	t := &wsTickets{mode: TicketsStateless}
	if secret == "" {
		if valkeyURL != "" {
			return nil, errors.New("auth: ws_ticket_valkey_url needs cookie_secret, so every UI server seals tickets with the same key")
		}
		secret = randomToken()
		t.mode = TicketsPerNode
	}
	var err error
	if t.cipher, err = newCookieCipher(secret); err != nil {
		return nil, err
	}
	if valkeyURL == "" {
		t.replay = &memoryReplay{used: map[string]time.Time{}}
		return t, nil
	}
	rdb, err := valkey.Dial(valkeyURL, valkey.Options{Timeout: replayTimeout})
	if err != nil {
		return nil, fmt.Errorf("auth: ws_ticket_valkey_url: %w", err)
	}
	t.replay, t.mode = valkeyReplay{rdb: rdb}, TicketsStatelessValkey
	return t, nil
}

func (t *wsTickets) issue(subject string, now time.Time) (string, error) {
	return sealWith(t.cipher.ticket, wsTicketPayload{Subject: subject, ID: rand.Text(), ExpiresAt: now.Add(wsTicketTTL)})
}

// consume accepts a ticket once, for the subject it was issued to and until it
// expires. An error means the replay store could not answer, so the ticket is
// refused.
func (t *wsTickets) consume(ctx context.Context, tok, subject string, now time.Time) (bool, error) {
	var p wsTicketPayload
	opened := openWith(t.cipher.ticket, tok, &p) == nil
	if !opened || p.ID == "" || p.Subject != subject || now.After(p.ExpiresAt) {
		return false, nil
	}
	// A millisecond floor keeps a ticket used at its expiry from being stored
	// with no expiry at all.
	return t.replay.use(ctx, p.ID, max(p.ExpiresAt.Sub(now), time.Millisecond), now)
}

func (t *wsTickets) close() error { return t.replay.close() }

// memoryReplay remembers used ticket IDs until they expire.
type memoryReplay struct {
	mu   sync.Mutex
	used map[string]time.Time
}

func (r *memoryReplay) use(_ context.Context, id string, ttl time.Duration, now time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, exp := range r.used {
		if now.After(exp) {
			delete(r.used, k)
		}
	}
	if _, seen := r.used[id]; seen {
		return false, nil
	}
	if len(r.used) >= maxConsumedTickets {
		return false, errTooManyTickets
	}
	r.used[id] = now.Add(ttl)
	return true, nil
}

func (r *memoryReplay) close() error { return nil }

// setNX is the part of a Valkey client valkeyReplay uses.
type setNX interface {
	SetNX(ctx context.Context, key string, value any, expiration time.Duration) *redis.BoolCmd
	Close() error
}

// valkeyReplay marks a ticket used with SET NX PX, which only one UI server
// can win.
type valkeyReplay struct{ rdb setNX }

func (r valkeyReplay) use(ctx context.Context, id string, ttl time.Duration, _ time.Time) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, replayTimeout)
	defer cancel()
	ok, err := r.rdb.SetNX(ctx, replayKeyPrefix+id, 1, ttl).Result()
	if err != nil {
		// The client's error can name the server; the URL may hold a password.
		return false, errTicketStore
	}
	return ok, nil
}

func (r valkeyReplay) close() error { return r.rdb.Close() }
