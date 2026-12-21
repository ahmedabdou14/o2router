package spool

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFileLockReleaseWithDuplicatedDescriptor(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "sink.spool.db")
	lock, err := acquireLock(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.release() })

	// A child forked by another goroutine can hold this description until exec.
	fd, err := unix.FcntlInt(lock.f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })

	if err := lock.release(); err != nil {
		t.Fatal(err)
	}
	next, err := acquireLock(path)
	if err != nil {
		t.Fatalf("reacquire after release with a duplicate still open: %v", err)
	}
	t.Cleanup(func() { _ = next.release() })
}
