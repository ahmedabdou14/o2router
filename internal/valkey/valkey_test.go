package valkey_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/ahmedabdou14/o2router/internal/valkey"
)

func TestDialPicksClientFromURL(t *testing.T) {
	t.Parallel()
	o := valkey.Options{Timeout: 250 * time.Millisecond, NoRetry: true}

	c, err := valkey.Dial("redis://:pw@db:6379/2?cluster=false", o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sc, ok := c.(*redis.Client)
	if !ok {
		t.Fatalf("standalone URL gave %T", c)
	}
	if opt := sc.Options(); opt.Addr != "db:6379" || opt.DB != 2 || opt.Password != "pw" ||
		opt.ReadTimeout != o.Timeout || opt.PoolTimeout != o.Timeout || opt.MaxRetries != 0 {
		t.Fatalf("standalone options = %+v", opt)
	}

	c, err = valkey.Dial("rediss://u:p%40ss@a:7000?cluster=true&addr=b:7001", valkey.Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cc, ok := c.(*redis.ClusterClient)
	if !ok {
		t.Fatalf("cluster=true gave %T", c)
	}
	if opt := cc.Options(); !slices.Equal(opt.Addrs, []string{"a:7000", "b:7001"}) || opt.Password != "p@ss" ||
		opt.TLSConfig == nil || opt.ReadTimeout != time.Second || opt.MaxRedirects != 3 {
		t.Fatalf("cluster options = %+v", opt)
	}
}

func TestDialRejectsWithoutEchoingURL(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{
		"rediss://:hunter2@db:6379?skip_verify=true",
		"http://:hunter2@db",
		"unix://:hunter2@/run/valkey.sock?cluster=true",
		"redis://:hunter2@db:6379?cluster=maybe",
		"redis://:hunter2@db:6379?addr=other:6379",
	} {
		_, err := valkey.Dial(raw, valkey.Options{})
		if !errors.Is(err, valkey.ErrInvalidURL) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("Dial(%q) = %v", raw, err)
		}
	}
}
