// Package valkey builds the go-redis client that every Valkey user in O2 Router
// shares, so one URL format reaches either a standalone server or a Valkey
// Cluster. It has no Bifrost or cgo dependency, so the dashboard can use it.
package valkey

import (
	"crypto/tls"
	"errors"
	"net/url"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/maintnotifications"
)

// ErrInvalidURL never carries the URL, which may hold a password.
var ErrInvalidURL = errors.New("invalid Valkey URL (want redis://, rediss:// or unix://, with cluster=true for Valkey Cluster; TLS must verify certificates)")

// Options tunes the client.
type Options struct {
	// Timeout bounds each dial, read, write and wait for a pooled connection.
	Timeout time.Duration
	// NoRetry stops go-redis from sending a failed command or dial again, for
	// callers that handle failures themselves. A cluster client still follows
	// MOVED and ASK, and may resend a command after a dropped connection.
	NoRetry bool
}

// Dial returns a client for rawURL that connects on first use. The URL takes
// go-redis's query options. cluster=true returns a Valkey Cluster client
// seeded from the host and any addr=host:port options.
func Dial(rawURL string, o Options) (redis.UniversalClient, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, ErrInvalidURL
	}
	q := u.Query()
	cluster := false
	if q.Has("cluster") {
		if cluster, err = strconv.ParseBool(q.Get("cluster")); err != nil {
			return nil, ErrInvalidURL
		}
		q.Del("cluster")
		u.RawQuery = q.Encode()
		rawURL = u.String()
	}
	off := &maintnotifications.Config{Mode: maintnotifications.ModeDisabled}
	if cluster {
		opt, err := redis.ParseClusterURL(rawURL)
		if err != nil || insecure(opt.TLSConfig) {
			return nil, ErrInvalidURL
		}
		opt.DialTimeout, opt.ReadTimeout, opt.WriteTimeout, opt.PoolTimeout = o.Timeout, o.Timeout, o.Timeout, o.Timeout
		opt.ContextTimeoutEnabled = true
		opt.MaintNotificationsConfig = off
		if o.NoRetry {
			opt.MaxRetries, opt.DialerRetries = -1, 1
		}
		return redis.NewClusterClient(opt), nil
	}
	opt, err := redis.ParseURL(rawURL)
	if err != nil || insecure(opt.TLSConfig) {
		return nil, ErrInvalidURL
	}
	opt.DialTimeout, opt.ReadTimeout, opt.WriteTimeout, opt.PoolTimeout = o.Timeout, o.Timeout, o.Timeout, o.Timeout
	opt.ContextTimeoutEnabled = true
	opt.MaintNotificationsConfig = off
	if o.NoRetry {
		opt.MaxRetries, opt.DialerRetries = -1, 1
	}
	return redis.NewClient(opt), nil
}

func insecure(c *tls.Config) bool { return c != nil && c.InsecureSkipVerify }
