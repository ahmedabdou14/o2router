package edge

import (
	"errors"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// setSendTimeout configures TCP_USER_TIMEOUT so Linux closes connections whose
// peer stops reading for longer than d instead of holding a stream indefinitely.
func setSendTimeout(c net.Conn, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return errors.New("connection does not expose syscall.Conn")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var set error
	if err := raw.Control(func(fd uintptr) {
		set = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(d.Milliseconds()))
	}); err != nil {
		return err
	}
	return set
}
