//go:build !linux

package edge

import (
	"net"
	"time"
)

func setSendTimeout(net.Conn, time.Duration) error { return nil }
