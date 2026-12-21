package apikeys

import (
	"context"
	"errors"
	"log/slog"
)

// Source is where the postgres backend reads keys. The plugin builds a
// Postgres source from Config; Options.Source replaces it, for tests or for an
// embedder that keeps keys elsewhere.
type Source interface {
	// FetchAll returns every key and the highest row_version among them.
	FetchAll(ctx context.Context) ([]SourceKey, int64, error)
	// FetchSince returns the keys whose row_version is above version, and the
	// highest row_version among them (version when there are none).
	FetchSince(ctx context.Context, version int64) ([]SourceKey, int64, error)
	// Watch calls notify whenever keys may have changed, including after it
	// reconnects, until ctx ends.
	Watch(ctx context.Context, notify func()) error
	Close() error
}

// SourceKey is one key as a Source holds it. It is validated exactly like a
// static key.
type SourceKey struct {
	StaticKey
	RowVersion int64
}

// validRows turns source rows, ordered by row_version, into store records.
// When rows repeat an ID the newest wins, so a rotated hash replaces the old
// one. A row that fails validation, or claims a hash another key holds, is left
// out and its ID, when it has a usable one, is returned in drop, so an earlier
// copy of the key stops working rather than keeping permissions its current
// row no longer states.
func validRows(rows []SourceKey, log *slog.Logger) (records []Record, drop []string) {
	byID := make(map[string]Record, len(rows))
	owner := make(map[string]string, len(rows))
	order := make([]string, 0, len(rows))
	for i := range rows {
		row := &rows[i]
		r, err := row.record()
		if id, taken := owner[r.Hash]; err == nil && taken && id != r.ID {
			err = errors.New("key_hash belongs to another key")
		}
		if err != nil {
			// The ID is safe to log; the error names fields, never the hash.
			log.Warn("apikeys: skipped an invalid key row", "id", row.ID, "row_version", row.RowVersion, "error", err)
			if idPattern.MatchString(row.ID) {
				id := IDPrefix + row.ID
				if old, ok := byID[id]; ok {
					delete(owner, old.Hash)
					delete(byID, id)
				}
				drop = append(drop, id)
			}
			continue
		}
		if old, ok := byID[r.ID]; ok {
			delete(owner, old.Hash)
		} else {
			order = append(order, r.ID)
		}
		r.RowVersion = row.RowVersion
		byID[r.ID], owner[r.Hash] = r, r.ID
	}
	records = make([]Record, 0, len(byID))
	for _, id := range order {
		if r, ok := byID[id]; ok {
			records = append(records, r)
			delete(byID, id)
		}
	}
	return records, drop
}
