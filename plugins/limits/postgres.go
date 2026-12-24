package limits

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	defaultPGPrefix    = "o2router_limits"
	defaultPGMaxConns  = 4
	defaultPGQueryWait = 2 * time.Second
	defaultPGConnect   = 3 * time.Second
)

var errDSN = errors.New("limits: postgres dsn is not a valid connection string")

// PostgresOptions configures PostgresStore. DSN is never logged.
type PostgresOptions struct {
	DSN              string
	MaxConns         int32
	MinConns         int32
	ConnectTimeout   time.Duration
	StatementTimeout time.Duration
	QueryTimeout     time.Duration
	Schema           string
	TablePrefix      string
	Lease            time.Duration
	MaxHold          time.Duration
	Span             time.Duration
	Burst            time.Duration
	FailMode         FailMode
	Now              func() time.Time
	PriorityOn       bool
	AIMD             aimdSettings
}

// PostgresStore is a shared Store backed by PostgreSQL.
// Admission for one scope takes a transaction advisory lock so replicas
// cannot deadlock by locking the same scopes in different orders.
type PostgresStore struct {
	pool           *pgxpool.Pool
	sql            pgSQL
	timeout        time.Duration
	connectTimeout time.Duration
	lease          time.Duration
	maxHold        time.Duration
	spanSec        int64
	burstSec       int64
	failMode       FailMode
	fallback       *MemoryStore
	log            *slog.Logger
	secrets        []string
	aimd           aimdSettings

	schemaMu      sync.Mutex
	schemaReady   atomic.Bool
	schemaRetryAt atomic.Int64
	downUntil     atomic.Int64
	queries       atomic.Int32
	poolFullAt    atomic.Int64
	degraded      atomic.Bool
	errors        atomic.Int64
	utilBits      atomic.Uint64
	pruneTick     atomic.Uint64
	closeOnce     sync.Once
	closed        atomic.Bool

	settledMu   sync.Mutex
	settledFn   func(int64, []BudgetAlert)
	retryMu     sync.Mutex
	retries     []finishRetry
	retryNotify chan struct{}
	stopRetry   context.CancelFunc
	retryWG     sync.WaitGroup
	// schemaProbe replaces the schema bootstrap in tests.
	schemaProbe func(context.Context) error
}

var errPostgresDown = errors.New("limits: postgres is unavailable")

// errCallerDone is an acquire that did not touch the pool because the caller
// was already finished. It is not a server failure.
var errCallerDone = errors.New("limits: caller ended before the pool was used")

var (
	_ Store          = (*PostgresStore)(nil)
	_ BudgetReserver = (*PostgresStore)(nil)
	_ LeaseRefresher = (*PostgresStore)(nil)
)

// NewPostgresStore opens a pool and creates tables when Postgres answers.
// A refused connection still returns a store so fail_mode can admit or shed
// until the server is back. A rejected login or a schema error does not.
func NewPostgresStore(ctx context.Context, opts PostgresOptions, log *slog.Logger) (*PostgresStore, error) {
	if log == nil {
		log = slog.Default()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	norm, err := normalizePostgresOptions(opts)
	if err != nil {
		return nil, err
	}
	cfg, err := pgxpool.ParseConfig(norm.DSN)
	if err != nil {
		return nil, errDSN
	}
	cfg.MaxConns = norm.MaxConns
	cfg.MinConns = norm.MinConns
	cfg.ConnConfig.ConnectTimeout = norm.ConnectTimeout
	// A hung idle connection fails its ping in half the query budget, at most 1s.
	// With max_conns 1 there is no other connection to try until that socket
	// finishes closing. pgxpool allows the close 15s.
	cfg.PingTimeout = min(norm.QueryTimeout/2, time.Second)
	if norm.StatementTimeout > 0 {
		cfg.ConnConfig.RuntimeParams["statement_timeout"] = strconv.FormatInt(norm.StatementTimeout.Milliseconds(), 10)
	}
	if norm.Schema != "" {
		cfg.ConnConfig.RuntimeParams["search_path"] = norm.Schema
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errDSN
	}
	sqlText, err := newPGSQL(norm.TablePrefix)
	if err != nil {
		pool.Close()
		return nil, err
	}
	s := &PostgresStore{
		pool: pool, sql: sqlText, timeout: norm.QueryTimeout, connectTimeout: norm.ConnectTimeout,
		lease: norm.Lease, maxHold: norm.MaxHold, spanSec: int64(norm.Span / time.Second),
		burstSec: int64(norm.Burst / time.Second), failMode: norm.FailMode, log: log,
		aimd: norm.AIMD,
		fallback: NewMemoryStoreWithOptions(MemoryOptions{
			Window: norm.Span, Lease: norm.Lease, MaxHold: norm.MaxHold, Now: norm.Now,
			Rolling: true, RollingSpan: norm.Span, BurstSpan: norm.Burst, PriorityOn: norm.PriorityOn,
		}),
	}
	for _, secret := range []string{norm.DSN, cfg.ConnConfig.Password} {
		if secret != "" {
			s.secrets = append(s.secrets, secret)
		}
	}
	if err := s.ensureSchema(ctx); err != nil {
		if schemaFatal(err) {
			pool.Close()
			return nil, fmt.Errorf("limits: postgres schema: %w", s.scrub(err))
		}
		s.degraded.Store(true)
		s.log.Warn("limits: postgres unavailable at startup; applying fail_mode until it answers", "error", s.scrub(err))
	}
	rctx, cancel := context.WithCancel(context.Background())
	s.stopRetry = cancel
	s.retryNotify = make(chan struct{}, 1)
	s.retryWG.Add(1)
	go s.retryLoop(rctx)
	return s, nil
}

func normalizePostgresOptions(opts PostgresOptions) (PostgresOptions, error) {
	if strings.TrimSpace(opts.DSN) == "" {
		return PostgresOptions{}, errors.New("limits: postgres dsn is required")
	}
	opts = fillPostgresOptions(opts)
	if err := validatePostgresOptions(opts); err != nil {
		return PostgresOptions{}, err
	}
	return opts, nil
}

func fillPostgresOptions(opts PostgresOptions) PostgresOptions {
	if opts.MaxConns <= 0 {
		opts.MaxConns = defaultPGMaxConns
	}
	if opts.ConnectTimeout <= 0 {
		opts.ConnectTimeout = defaultPGConnect
	}
	if opts.QueryTimeout <= 0 {
		opts.QueryTimeout = defaultPGQueryWait
	}
	if opts.StatementTimeout <= 0 {
		opts.StatementTimeout = opts.QueryTimeout
	}
	if opts.Lease <= 0 {
		opts.Lease = defaultLease
	}
	if opts.MaxHold <= 0 {
		opts.MaxHold = max(defaultMaxHold, opts.Lease)
	}
	if opts.Span <= 0 {
		opts.Span = defaultRollingSpan
	}
	if opts.Burst <= 0 {
		opts.Burst = defaultBurstSpan
	}
	if opts.TablePrefix == "" {
		opts.TablePrefix = defaultPGPrefix
	}
	if opts.FailMode == "" {
		opts.FailMode = FailOpen
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	opts.AIMD = fillAIMD(opts.AIMD)
	return opts
}

func fillAIMD(s aimdSettings) aimdSettings {
	if s.floor <= 0 {
		s.floor = 250
	}
	if s.step <= 0 {
		s.step = 50
	}
	if s.cool <= 0 {
		s.cool = 10 * time.Second
	}
	if s.every <= 0 {
		s.every = time.Minute
	}
	return s
}

func validatePostgresOptions(opts PostgresOptions) error {
	if opts.MaxConns > 32 {
		return errors.New("limits: postgres max_conns must be at most 32")
	}
	if opts.MinConns < 0 || opts.MinConns > opts.MaxConns {
		return errors.New("limits: postgres min_conns must be between 0 and max_conns")
	}
	if opts.Span%time.Second != 0 || opts.Burst%time.Second != 0 {
		return errors.New("limits: postgres rolling windows must be whole seconds")
	}
	if opts.Burst >= opts.Span {
		return errors.New("limits: burst window must be shorter than the rolling window")
	}
	if !safeIdent(opts.TablePrefix) || (opts.Schema != "" && !safeIdent(opts.Schema)) {
		return errors.New("limits: postgres schema and table_prefix must be lowercase identifiers")
	}
	return nil
}

func safeIdent(s string) bool {
	if s == "" || len(s) > 40 {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r == '_':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

func schemaFatal(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	switch pgErr.Code {
	case "40P01", "40001", "55P03", "57014", "53300", "57P03", "08000", "08006", "08001", "08003", "23505":
		return false
	default:
		return true
	}
}

func (s *PostgresStore) scrub(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	for _, secret := range s.secrets {
		msg = strings.ReplaceAll(msg, secret, "[redacted]")
	}
	return errors.New(msg)
}

func (s *PostgresStore) noteErr(err error) {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, errPostgresDown) || errors.Is(err, errPoolBusy) {
		return
	}
	s.errors.Add(1)
	s.degraded.Store(true)
	if s.log != nil {
		s.log.Warn("limits: postgres request failed", "error", s.scrub(err))
	}
}

func (s *PostgresStore) noteOK() {
	s.degraded.Store(false)
	s.downUntil.Store(0)
}

// noteReadyFailure records a readiness probe that could not reach Postgres.
// The probe's own deadline is not a reason to ignore a hung dial. A full pool
// and a caller cancel are not outages.
func (s *PostgresStore) noteReadyFailure(ctx context.Context, err error) {
	if err == nil || errors.Is(err, errPoolBusy) {
		return
	}
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	s.noteOutage(context.Background(), err)
}

// noteOutage records a server failure and pauses new work. errPostgresDown is
// the pause itself, and a caller that already gave up does not count.
func (s *PostgresStore) noteOutage(ctx context.Context, err error) {
	if err == nil || errors.Is(err, errPostgresDown) {
		return
	}
	if ctx != nil && ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return
	}
	if serverUnreachable(err) {
		s.armDown()
	}
	s.noteErr(err)
}

// armDown pauses new work after the server stops answering. The caller still
// records the error. A cancelled caller must not arm it.
func (s *PostgresStore) armDown() {
	wait := s.connectTimeout
	if wait <= 0 {
		wait = defaultPGConnect
	}
	s.downUntil.Store(time.Now().Add(wait).UnixNano())
}

func (s *PostgresStore) unavailable() bool {
	return s.downUntil.Load() > time.Now().UnixNano()
}

// retryAdmit reports whether a failed admission should try the same member again.
// A timeout or an unreachable server pauses later admissions instead of spending
// a second query budget, and a caller that already gave up is not retried.
func (s *PostgresStore) retryAdmit(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, errPoolBusy) {
		return false
	}
	if serverUnreachable(err) {
		s.armDown()
		return false
	}
	return true
}

// Degraded reports that the last Postgres call failed.
func (s *PostgresStore) Degraded() bool { return s != nil && s.degraded.Load() }

// ErrorsTotal is the number of failed Postgres calls.
func (s *PostgresStore) ErrorsTotal() int64 {
	if s == nil {
		return 0
	}
	return s.errors.Load()
}

// RollingUtilization is the highest fill ratio from the latest admission.
func (s *PostgresStore) RollingUtilization() float64 {
	if s == nil {
		return 0
	}
	return math.Float64frombits(s.utilBits.Load())
}

func (s *PostgresStore) noteUtil(v float64) { s.utilBits.Store(math.Float64bits(v)) }

func (s *PostgresStore) ready(ctx context.Context) bool {
	if s == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return false
	}
	if !s.schemaReady.Load() {
		if s.pool == nil || s.ensureSchema(ctx) != nil {
			return false
		}
	}
	if s.pool == nil || s.unavailable() {
		return false
	}
	conn, err := s.acquire(ctx)
	if err != nil {
		return s.readyFromAcquire(ctx, err)
	}
	defer s.release(conn)
	if deadline, ok := ctx.Deadline(); ok && readyPingSkipped(time.Until(deadline), s.queryWait()) {
		return s.readyInconclusive()
	}
	pctx, cancel := context.WithTimeout(ctx, s.queryWait())
	defer cancel()
	if err := conn.Ping(pctx); err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return false
		}
		s.noteReadyFailure(ctx, err)
		return false
	}
	s.noteOK()
	return true
}

// readyFromAcquire reports a probe that did not obtain a connection.
// A caller that was already finished is not a server failure.
func (s *PostgresStore) readyFromAcquire(ctx context.Context, err error) bool {
	if errors.Is(err, errPoolBusy) {
		return s.readyInconclusive()
	}
	if !errors.Is(err, errCallerDone) {
		s.noteReadyFailure(ctx, err)
	}
	return false
}

// readyInconclusive is a probe that neither reached Postgres nor proved the
// pool was only busy. It must not report ready while a failure is still in force.
func (s *PostgresStore) readyInconclusive() bool {
	return !s.unavailable() && !s.degraded.Load()
}

// readyPingSkipped reports that the time left cannot cover this store's query
// budget. A deadline that matches the budget still pings: time.Until is already
// a little under it. A remainder under 200ms still pings when it is within
// budgetSlack of that budget.
func readyPingSkipped(left, queryWait time.Duration) bool {
	return left+budgetSlack(queryWait) < queryWait && left < 200*time.Millisecond
}

// Close closes the pool.
func (s *PostgresStore) Close() error {
	if s == nil || s.pool == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.stopRetry != nil {
			s.stopRetry()
		}
		s.retryWG.Wait()
		s.pool.Close()
	})
	return nil
}

func (s *PostgresStore) onSettled(fn func(int64, []BudgetAlert)) {
	s.settledMu.Lock()
	s.settledFn = fn
	s.settledMu.Unlock()
}

// Admit counts the request against every scope or none.
func (s *PostgresStore) Admit(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, estimate int) (Held, *Refusal) {
	return s.AdmitBudget(ctx, tenant, requestID, scopes, estimate, 0)
}

// AdmitBudget reserves reserveMicroUSD on every budgeted window when it is above zero.
func (s *PostgresStore) AdmitBudget(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, estimate int, reserveMicroUSD int64) (Held, *Refusal) {
	if len(scopes) == 0 {
		return Held{}, nil
	}
	if err := s.ensureSchema(ctx); err != nil {
		return s.failAdmit(ctx, tenant, requestID, scopes, estimate, err)
	}
	if s.unavailable() {
		return s.failAdmit(ctx, tenant, requestID, scopes, estimate, errPostgresDown)
	}
	s.pruneSettlements(ctx)
	reserve := max(reserveMicroUSD, 0)
	member := randText()
	held, refusal, err := s.admit(ctx, scopes, estimate, reserve, member)
	if s.retryAdmit(ctx, err) {
		held, refusal, err = s.admit(ctx, scopes, estimate, reserve, member)
	}
	if err != nil {
		return s.failAdmit(ctx, tenant, requestID, scopes, estimate, err)
	}
	s.noteOK()
	return held, refusal
}

func (s *PostgresStore) failAdmit(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, estimate int, err error) (Held, *Refusal) {
	s.noteOutage(ctx, err)
	switch s.failMode {
	case FailClosed:
		return Held{}, &Refusal{
			Scope: scopeGlobal, Kind: KindUnavailable, RetryAfter: time.Second, StatusCode: http.StatusServiceUnavailable,
		}
	case LocalFallback:
		held, ref := s.fallback.Admit(ctx, tenant, requestID, scopes, estimate)
		return held, ref
	default:
		return Held{skipped: true}, nil
	}
}

// Finish reconciles one admission. Repeating it with the same member does not charge again.
func (s *PostgresStore) Finish(ctx context.Context, tenant, requestID string, scopes []ScopeLimit, tokens int, costMicroUSD int64, held Held) ([]BudgetAlert, bool) {
	if len(scopes) == 0 || held.skipped {
		return nil, false
	}
	if held.usedLocal {
		return s.fallback.Finish(ctx, tenant, requestID, scopes, tokens, costMicroUSD, held)
	}
	ctx = spanOnly(ctx)
	if s.unavailable() {
		s.enqueueFinish(finishRetry{
			scopes: scopes, tokens: tokens, cost: costMicroUSD, held: held,
			deadline: time.Now().Add(retryFor),
		})
		return nil, false
	}
	alerts, charged, err := s.finish(ctx, scopes, tokens, costMicroUSD, held, false)
	if err != nil && serverUnreachable(err) {
		s.armDown()
	}
	if err != nil {
		s.noteErr(err)
		s.enqueueFinish(finishRetry{
			scopes: scopes, tokens: tokens, cost: costMicroUSD, held: held,
			deadline: time.Now().Add(retryFor),
		})
		return nil, false
	}
	s.noteOK()
	return alerts, charged
}

// Release returns an admission once. A later Finish or a second Release does not move counters again.
func (s *PostgresStore) Release(ctx context.Context, _, _ string, scopes []ScopeLimit, held Held) error {
	if held.skipped {
		return nil
	}
	if held.usedLocal {
		s.fallback.Release(held, scopes)
		return nil
	}
	ctx = spanOnly(ctx)
	if s.unavailable() {
		s.enqueueFinish(finishRetry{scopes: scopes, held: held, release: true, deadline: time.Now().Add(retryFor)})
		return errPostgresDown
	}
	_, _, err := s.finish(ctx, scopes, 0, 0, held, true)
	if err != nil {
		if serverUnreachable(err) {
			s.armDown()
		}
		s.noteErr(err)
		s.enqueueFinish(finishRetry{scopes: scopes, held: held, release: true, deadline: time.Now().Add(retryFor)})
		return s.scrub(err)
	}
	s.noteOK()
	return nil
}

// Refresh extends leases and budget reservations up to max hold.
func (s *PostgresStore) Refresh(ctx context.Context, tenant string, held Held, scopes []ScopeLimit) bool {
	if held.member == "" || held.skipped {
		return false
	}
	if held.usedLocal {
		return s.fallback.Refresh(ctx, tenant, held, scopes)
	}
	if s.unavailable() {
		return true
	}
	if ctx != nil && ctx.Err() != nil {
		return true
	}
	ok, err := s.refresh(ctx, held, scopes)
	if err != nil {
		s.noteOutage(ctx, err)
		return true
	}
	s.noteOK()
	return ok
}
