package gateway

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/framework/livestore"
	"github.com/maximhq/bifrost/transports/v2/bifrost-http/lib"

	"github.com/ahmedabdou14/o2router/cluster"
)

const (
	kvEventSet    = "kv.set"
	kvEventDelete = "kv.delete"
	kvTargetType  = "kv"

	// kvQueueSize bounds the writes waiting to be published. Bifrost calls the
	// delegate on the request path, so a slow bus drops writes instead of
	// stalling requests.
	kvQueueSize = 1024
	// kvDrainTimeout bounds publishing the writes still queued at shutdown.
	kvDrainTimeout = 500 * time.Millisecond

	// kvTombstoneCap bounds the remembered peer deletes, and kvTombstoneTTL is
	// how long one is kept when the table is full. Entries are short lived, so
	// a set reordered behind its delete arrives well within it.
	kvTombstoneCap = 4096
	kvTombstoneTTL = time.Hour

	// kvKeyIterations matches the PBKDF2 count Bifrost uses for its own data
	// key. The salt is fixed because every node must derive the same keys from
	// the passphrase alone.
	kvKeyIterations = 600_000
	kvKeySalt       = "inland-cluster-kv-v1-pbkdf2-sha256-salt"
)

// kvSync replicates Bifrost's shared live-store tables (session affinity,
// routing warmup, poll leases, realtime client secret mappings, resumable
// upload sessions) through the bus.
//
// Keys and values can be credentials (an ek_bf_ token is part of its key, and
// values hold provider tokens and virtual keys), so the whole entry is sealed
// with AES-256-GCM under a key derived from the encryption passphrase, and the
// event carries only a keyed fingerprint of the table and key. Remote entries
// are applied with PutIfNewer and DeleteIfNewer, which observers never hear,
// so they are not published again.
//
// Bifrost calls the observers after releasing its lock, so a node can publish
// a delete before the set it follows. DeleteIfNewer keeps no tombstone, so
// kvSync remembers recent peer deletes and drops a set no newer than one.
type kvSync struct {
	tables  map[string]sharedTable
	bus     cluster.EventBus
	nodeID  string
	sealKey []byte
	fpKey   []byte
	log     *slog.Logger
	stats   *syncStats

	queue   chan kvWrite
	stopped atomic.Bool

	mu         sync.Mutex
	tombstones map[string]int64 // key fingerprint -> newest delete time
}

// kvWrite is a local write waiting to be sealed and published. Sealing runs
// on the publisher, not in Bifrost's observer, which is on the request path.
type kvWrite struct {
	typ   string
	entry kvEntry
}

// kvEntry is the sealed body of a kv event.
type kvEntry struct {
	Table     string          `json:"t"`
	Key       string          `json:"k"`
	Value     json.RawMessage `json:"v,omitempty"`
	At        int64           `json:"at"`
	ExpiresAt int64           `json:"exp,omitempty"`
}

// newKVSync derives its keys from the encryption passphrase with PBKDF2 and
// HKDF over SHA-256. Bifrost's own data key is not used: it is Argon2id on
// standard builds and PBKDF2 in FIPS mode, so nodes that differ in FIPS mode
// would derive different keys.
func newKVSync(tables map[string]sharedTable, bus cluster.EventBus, nodeID, passphrase string, log *slog.Logger, stats *syncStats) (*kvSync, error) {
	sealKey, fpKey, err := deriveKVKeys(passphrase)
	if err != nil {
		return nil, err
	}
	return &kvSync{
		tables: tables, bus: bus, nodeID: nodeID, sealKey: sealKey, fpKey: fpKey, log: log, stats: stats,
		queue: make(chan kvWrite, kvQueueSize), tombstones: map[string]int64{},
	}, nil
}

func deriveKVKeys(passphrase string) (sealKey, fpKey []byte, err error) {
	if passphrase == "" {
		return nil, nil, errors.New("no encryption key")
	}
	master, err := pbkdf2.Key(sha256.New, passphrase, []byte(kvKeySalt), kvKeyIterations, 32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(master)
	if sealKey, err = hkdf.Key(sha256.New, master, nil, "inland cluster kv seal v1", 32); err != nil {
		return nil, nil, err
	}
	fpKey, err = hkdf.Key(sha256.New, master, nil, "inland cluster kv fingerprint v1", 32)
	return sealKey, fpKey, err
}

// sharedTable is one shared table, with its values carried as JSON.
type sharedTable interface {
	observe(k *kvSync, table string)
	apply(e kvEntry, set bool) error
}

type typedTable[V any] struct{ t *livestore.Table[string, V] }

// observe publishes every local write to the table. Observers are set before
// this node serves requests and never cleared.
func (t typedTable[V]) observe(k *kvSync, table string) {
	t.t.OnSet(func(key string, v V, writtenAt, expiresAt int64) {
		raw, err := json.Marshal(v)
		if err != nil {
			k.stats.kvErrors.inc(context.Background())
			return
		}
		k.enqueue(kvEventSet, kvEntry{Table: table, Key: key, Value: raw, At: writtenAt, ExpiresAt: expiresAt})
	})
	t.t.OnDelete(func(key string, deletedAt int64) {
		k.enqueue(kvEventDelete, kvEntry{Table: table, Key: key, At: deletedAt})
	})
}

func (t typedTable[V]) apply(e kvEntry, set bool) error {
	if !set {
		t.t.DeleteIfNewer(e.Key, e.At)
		return nil
	}
	var v V
	if err := json.Unmarshal(e.Value, &v); err != nil {
		return err
	}
	t.t.PutIfNewer(e.Key, v, e.At, e.ExpiresAt)
	return nil
}

func addTable[V any](m map[string]sharedTable, t *livestore.Table[string, V]) {
	if t != nil {
		m[t.Name()] = typedTable[V]{t}
	}
}

// sharedTables lists every table in Bifrost's SharedTables by name.
func sharedTables(t *lib.SharedTables) map[string]sharedTable {
	m := map[string]sharedTable{}
	addTable(m, t.Sessions)
	addTable(m, t.Warm)
	addTable(m, t.BatchPollLeases)
	addTable(m, t.VideoPollLeases)
	addTable(m, t.InteractionPollLeases)
	addTable(m, t.ResponsePollLeases)
	addTable(m, t.GenAIUploads)
	addTable(m, t.RealtimeKeys)
	return m
}

// observe makes every table publish its local writes.
func (k *kvSync) observe() {
	for name, t := range k.tables {
		t.observe(k, name)
	}
}

func (k *kvSync) enqueue(typ string, e kvEntry) {
	if k.stopped.Load() {
		return
	}
	select {
	case k.queue <- kvWrite{typ, e}:
	default:
		k.stats.kvDropped.inc(context.Background())
	}
}

// run publishes queued writes until ctx ends, then publishes what is still
// queued for up to kvDrainTimeout.
func (k *kvSync) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			k.drain(nil)
			return
		case w := <-k.queue:
			if ctx.Err() != nil {
				k.drain(&w)
				return
			}
			k.publish(ctx, w)
		}
	}
}

// drain publishes next, if set, and then the queue, until it is empty or
// kvDrainTimeout passes.
func (k *kvSync) drain(next *kvWrite) {
	ctx, cancel := context.WithTimeout(context.Background(), kvDrainTimeout)
	defer cancel()
	if next != nil {
		k.publish(ctx, *next)
	}
	for ctx.Err() == nil {
		select {
		case w := <-k.queue:
			k.publish(ctx, w)
		default:
			return
		}
	}
}

func (k *kvSync) publish(ctx context.Context, w kvWrite) {
	ev, err := k.seal(w.typ, w.entry)
	if err == nil {
		pctx, cancel := context.WithTimeout(ctx, clusterBusTimeout)
		_, err = k.bus.Publish(pctx, cluster.TopicKV, ev)
		cancel()
	}
	if err != nil {
		k.stats.kvErrors.inc(ctx)
		k.log.Warn("o2router: cluster: publish key-value write", "error", err)
		return
	}
	k.stats.kvPublished.inc(ctx)
}

// apply replays a peer's write. A bad event is counted and skipped so the
// stream keeps moving.
func (k *kvSync) apply(ctx context.Context, ev cluster.Event) error {
	if ev.NodeID == k.nodeID {
		return nil
	}
	e, err := k.open(ev)
	if err == nil {
		t := k.tables[e.Table]
		switch {
		case t == nil:
			err = errKVTable
		case ev.Type == kvEventSet:
			if !k.buried(ev.TargetID, e.At) {
				err = t.apply(e, true)
			}
		case ev.Type == kvEventDelete:
			k.bury(ev.TargetID, e.At)
			err = t.apply(e, false)
		}
	}
	if err != nil {
		k.stats.kvErrors.inc(ctx)
		k.log.Warn("o2router: cluster: apply key-value write", "type", ev.Type, "target_id", ev.TargetID, "error", err)
		return nil
	}
	k.stats.kvApplied.inc(ctx)
	return nil
}

// bury records a peer's delete of the key with fingerprint fp.
func (k *kvSync) bury(fp string, at int64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if prev, ok := k.tombstones[fp]; ok {
		k.tombstones[fp] = max(prev, at)
		return
	}
	if len(k.tombstones) >= kvTombstoneCap {
		k.pruneTombstones()
	}
	k.tombstones[fp] = at
}

// buried reports whether a set written at `at` is no newer than a remembered
// delete of its key. A newer set ends the tombstone.
func (k *kvSync) buried(fp string, at int64) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	deletedAt, ok := k.tombstones[fp]
	switch {
	case !ok:
		return false
	case at <= deletedAt:
		return true
	}
	delete(k.tombstones, fp)
	return false
}

// pruneTombstones drops tombstones older than kvTombstoneTTL, and the oldest
// one when none is. The caller holds k.mu.
func (k *kvSync) pruneTombstones() {
	cutoff := time.Now().Add(-kvTombstoneTTL).UnixNano()
	oldestFP, oldest := "", int64(math.MaxInt64)
	for fp, at := range k.tombstones {
		if at < cutoff {
			delete(k.tombstones, fp)
		} else if at < oldest {
			oldestFP, oldest = fp, at
		}
	}
	if len(k.tombstones) >= kvTombstoneCap {
		delete(k.tombstones, oldestFP)
	}
}

func (k *kvSync) gap(ctx context.Context, reason string) {
	k.stats.kvGaps.inc(ctx)
	k.log.Warn("o2router: cluster: key-value writes were lost; entries written meanwhile exist only on their own node until they expire", "reason", reason)
}

var (
	errKVEvent = errors.New("invalid key-value event")
	errKVTable = errors.New("key-value event names a table this node does not have")
)

// kvSaltLen is the random salt each event carries. HKDF derives the event's
// own GCM key from it, so no key seals more than one event and the 2^32 bound
// on random 96-bit nonces under one key never applies.
const kvSaltLen = 32

// eventAEAD returns the GCM for one event. GCM draws its own nonce, the only
// GCM mode GODEBUG=fips140=only allows.
func (k *kvSync) eventAEAD(salt []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, k.sealKey, salt, "inland cluster kv event v2", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// seal encrypts e into an event whose payload is salt, nonce, ciphertext and
// tag. The type, node and fingerprint are the additional data, so a sealed set
// cannot be replayed as a delete or under another node's name.
func (k *kvSync) seal(typ string, e kvEntry) (cluster.Event, error) {
	plain, err := json.Marshal(e)
	if err != nil {
		return cluster.Event{}, err
	}
	ev := cluster.Event{NodeID: k.nodeID, Type: typ, TargetType: kvTargetType, TargetID: k.fingerprint(e.Table, e.Key)}
	salt := make([]byte, kvSaltLen)
	_, _ = rand.Read(salt)
	aead, err := k.eventAEAD(salt)
	if err != nil {
		return cluster.Event{}, err
	}
	sealed := aead.Seal(salt, nil, plain, kvAAD(ev)) //nolint:gosec // NewGCMWithRandomNonce draws the nonce
	if ev.Payload, err = json.Marshal(sealed); err != nil {
		return cluster.Event{}, err
	}
	return ev, nil
}

func (k *kvSync) open(ev cluster.Event) (kvEntry, error) {
	var sealed []byte
	var e kvEntry
	if json.Unmarshal(ev.Payload, &sealed) != nil || len(sealed) < kvSaltLen {
		return e, errKVEvent
	}
	aead, err := k.eventAEAD(sealed[:kvSaltLen])
	if err != nil {
		return e, errKVEvent
	}
	plain, err := aead.Open(nil, nil, sealed[kvSaltLen:], kvAAD(ev))
	if err != nil || json.Unmarshal(plain, &e) != nil || e.Key == "" || k.fingerprint(e.Table, e.Key) != ev.TargetID {
		return kvEntry{}, errKVEvent
	}
	return e, nil
}

func kvAAD(ev cluster.Event) []byte {
	return []byte(ev.Type + "\x00" + ev.NodeID + "\x00" + ev.TargetID)
}

// fingerprint names a table's key without revealing it. It is keyed, so a
// guessed key cannot be confirmed without the encryption key.
func (k *kvSync) fingerprint(table, key string) string {
	m := hmac.New(sha256.New, k.fpKey)
	m.Write([]byte(table + "\x00" + key))
	return hex.EncodeToString(m.Sum(nil)[:12])
}
