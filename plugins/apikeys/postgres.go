package apikeys

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	pgQueryTimeout = 30 * time.Second
	// pgHeartbeat is how long the LISTEN connection waits for a notification
	// before it pings, so a connection that died silently is replaced.
	pgHeartbeat    = 10 * time.Second
	pgBackoffBase  = 100 * time.Millisecond
	pgBackoffCap   = 5 * time.Second
	pgPoolMaxConns = 2
)

var errDSN = errors.New("apikeys: dsn is not a valid Postgres connection string")

// postgresSource reads keys from a Postgres table and wakes on its NOTIFY
// channel. The pool serves the fetches; Watch holds one more connection for
// LISTEN.
type postgresSource struct {
	pool    *pgxpool.Pool
	listen  *pgx.ConnConfig
	channel string
	secrets []string // scrubbed from every error
	log     *slog.Logger

	all, since string
}

// newPostgresSource validates the DSN and builds a lazily connecting pool.
// Errors never include the DSN.
func newPostgresSource(cfg Config, log *slog.Logger) (*postgresSource, error) {
	pc, err := pgxpool.ParseConfig(cfg.DSN)
	if err != nil {
		return nil, errDSN
	}
	pc.MaxConns = pgPoolMaxConns
	pc.ConnConfig.ConnectTimeout = cfg.ConnectTimeout
	pool, err := pgxpool.NewWithConfig(context.Background(), pc)
	if err != nil {
		return nil, errDSN
	}
	table := pgx.Identifier{cfg.Table}.Sanitize()
	query := `SELECT id, key_hash, coalesce(name, ''),
	coalesce(user_id, ''), coalesce(user_email, ''), user_cidrs,
	coalesce(team_id, ''), coalesce(team_name, ''), team_cidrs,
	coalesce(customer_id, ''), coalesce(customer_name, ''), customer_cidrs,
	key_cidrs, allowed_models, allowed_mcp_tools, dedicated_models, default_fallbacks,
	expires_at, revoked_at, row_version
FROM ` + table
	s := &postgresSource{
		pool:    pool,
		listen:  pc.ConnConfig.Copy(),
		channel: cfg.ListenChannel,
		log:     log,
		all:     query + " ORDER BY row_version",
		since:   query + " WHERE row_version > $1 ORDER BY row_version",
	}
	for _, v := range []string{cfg.DSN, pc.ConnConfig.Password} {
		if v != "" {
			s.secrets = append(s.secrets, v)
		}
	}
	return s, nil
}

// scrub removes the DSN and password from err. pgx errors name the host,
// user and database but not the password; the DSN check is belt and braces.
func (s *postgresSource) scrub(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, v := range s.secrets {
		msg = strings.ReplaceAll(msg, v, "[redacted]")
	}
	return errors.New(msg)
}

func (s *postgresSource) FetchAll(ctx context.Context) ([]SourceKey, int64, error) {
	return s.fetch(ctx, s.all, 0)
}

func (s *postgresSource) FetchSince(ctx context.Context, version int64) ([]SourceKey, int64, error) {
	return s.fetch(ctx, s.since, version)
}

func (s *postgresSource) fetch(ctx context.Context, query string, version int64) ([]SourceKey, int64, error) {
	ctx, cancel := context.WithTimeout(ctx, pgQueryTimeout)
	defer cancel()
	var args []any
	if query == s.since {
		args = []any{version}
	}
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, version, s.scrub(err)
	}
	defer rows.Close()
	var out []SourceKey
	high := version
	for rows.Next() {
		var k SourceKey
		var expires, revoked *time.Time
		if err := rows.Scan(&k.ID, &k.Hash, &k.Name,
			&k.User.ID, &k.User.Email, &k.User.CIDRs,
			&k.Team.ID, &k.Team.Name, &k.Team.CIDRs,
			&k.Customer.ID, &k.Customer.Name, &k.Customer.CIDRs,
			&k.CIDRs, &k.AllowedModels, &k.AllowedMCPTools, &k.DedicatedModels, &k.DefaultFallbacks,
			&expires, &revoked, &k.RowVersion); err != nil {
			return nil, version, s.scrub(err)
		}
		k.ExpiresAt, k.RevokedAt = expires, revoked
		high = max(high, k.RowVersion)
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, version, s.scrub(err)
	}
	return out, high, nil
}

// Watch listens on the channel until ctx ends, reconnecting with jittered
// backoff. It calls notify after every (re)connect, because changes made while
// it was not listening sent no notification it could see.
func (s *postgresSource) Watch(ctx context.Context, notify func()) error {
	return s.watch(ctx, notify, func(context.Context) error { notify(); return nil })
}

func (s *postgresSource) watch(ctx context.Context, notify func(), onListen func(context.Context) error) error {
	backoff := pgBackoffBase
	for {
		if err := s.listenOnce(ctx, notify, func() error {
			if err := onListen(ctx); err != nil {
				return err
			}
			backoff = pgBackoffBase
			return nil
		}); ctx.Err() == nil {
			s.log.Warn("apikeys: postgres LISTEN connection lost; reconnecting", "error", s.scrub(err))
		}
		wait := backoff/2 + rand.N(backoff/2+1) //nolint:gosec // jitter, not a secret
		backoff = min(backoff*2, pgBackoffCap)
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

func (s *postgresSource) listenOnce(ctx context.Context, notify func(), onListen func() error) error {
	conn, err := pgx.ConnectConfig(ctx, s.listen.Copy())
	if err != nil {
		return err
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		_ = conn.Close(cctx)
		cancel()
	}()
	if _, err := conn.Exec(ctx, "LISTEN "+pgx.Identifier{s.channel}.Sanitize()); err != nil {
		return err
	}
	if err := onListen(); err != nil {
		return err
	}
	for {
		wctx, cancel := context.WithTimeout(ctx, pgHeartbeat)
		_, err := conn.WaitForNotification(wctx)
		cancel()
		switch {
		case err == nil:
			notify()
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, context.DeadlineExceeded) || pgconnTimeout(err):
			pctx, cancel := context.WithTimeout(ctx, pgHeartbeat)
			err = conn.Ping(pctx)
			cancel()
			if err != nil {
				return fmt.Errorf("heartbeat: %w", err)
			}
		default:
			return err
		}
	}
}

// pgconnTimeout reports a timeout pgx surfaces as a net error rather than the
// context's error.
func pgconnTimeout(err error) bool {
	var t interface{ Timeout() bool }
	return errors.As(err, &t) && t.Timeout()
}

func (s *postgresSource) Close() error {
	s.pool.Close()
	return nil
}
