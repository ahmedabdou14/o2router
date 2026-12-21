package spool_test

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/plugins/usage/spool"
)

func entries(prefix string, n int) []spool.Entry {
	out := make([]spool.Entry, n)
	for i := range out {
		id := fmt.Sprintf("%s-%d", prefix, i)
		out[i] = spool.Entry{EventID: id, EndedAt: time.UnixMicro(int64(i)).UTC(), Data: []byte(`{"id":"` + id + `"}`)}
	}
	return out
}

func TestSpool_Lifecycle(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "sink.spool.db")
	sp, err := spool.Open(ctx, path, spool.Caps{Waiting: 100, Refused: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spool.Open(ctx, path, spool.Caps{}); err == nil {
		t.Fatal("a second Open of a locked spool succeeded")
	}
	if err := sp.Append(ctx, entries("e", 3)); err != nil {
		t.Fatal(err)
	}
	if err := sp.Append(ctx, entries("big", 10)); !errors.Is(err, spool.ErrFull) {
		t.Fatalf("Append past the cap = %v, want ErrFull", err)
	}
	got, err := sp.Next(ctx, 0, 10)
	if err != nil || len(got) != 3 || got[1].EventID != "e-1" || string(got[1].Data) != `{"id":"e-1"}` {
		t.Fatalf("Next = %+v, %v", got, err)
	}
	if err := sp.Refuse(ctx, []spool.Refusal{{Entry: got[1], Reason: "400"}}); err != nil {
		t.Fatal(err)
	}
	if err := sp.Remove(ctx, []int64{got[0].ID, got[2].ID}); err != nil {
		t.Fatal(err)
	}
	if st := sp.Stats(); st.Waiting != 0 || st.Refused != 1 {
		t.Fatalf("stats = %+v, want only the refused event", st)
	}
	if err := sp.Close(); err != nil {
		t.Fatal(err)
	}

	sp, err = spool.Open(ctx, path, spool.Caps{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sp.Close() }()
	if st := sp.Stats(); st.Waiting != 0 || st.Refused != 1 {
		t.Fatalf("stats after reopening = %+v", st)
	}
}

func TestSpool_DeletesFileOnceEmpty(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "sink.spool.db")
	sp, err := spool.Open(ctx, path, spool.Caps{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sp.Close() }()
	if err := sp.Append(ctx, entries("e", 2)); err != nil {
		t.Fatal(err)
	}
	got, _ := sp.Next(ctx, 0, 10)
	if err := sp.Remove(ctx, []int64{got[0].ID, got[1].ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty spool file kept: %v", err)
	}
}

func TestSpool_AppendIDsAndKeepOpen(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "wal.spool.db")
	sp, err := spool.Open(ctx, path, spool.Caps{KeepOpen: true})
	if err != nil {
		t.Fatal(err)
	}

	ids1, err := sp.AppendIDs(ctx, entries("a", 3))
	if err != nil {
		t.Fatal(err)
	}
	if len(ids1) != 3 || ids1[0] <= 0 || ids1[0] >= ids1[1] || ids1[1] >= ids1[2] {
		t.Fatalf("AppendIDs = %v, want 3 strictly increasing positive IDs", ids1)
	}
	got, err := sp.Next(ctx, 0, 10)
	if err != nil || len(got) != 3 {
		t.Fatalf("Next = %+v, %v", got, err)
	}
	for i := range got {
		if got[i].ID != ids1[i] {
			t.Fatalf("row %d ID = %d, want %d", i, got[i].ID, ids1[i])
		}
	}

	info1, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat after first append: %v", err)
	}
	if err := sp.Remove(ctx, ids1); err != nil {
		t.Fatal(err)
	}
	info2, err := os.Stat(path)
	if err != nil {
		t.Fatalf("KeepOpen spool deleted file while open: %v", err)
	}
	if !os.SameFile(info1, info2) {
		t.Fatal("KeepOpen spool replaced the underlying file across an empty batch")
	}

	ids2, err := sp.AppendIDs(ctx, entries("b", 2))
	if err != nil {
		t.Fatal(err)
	}
	if len(ids2) != 2 || ids2[0] <= ids1[2] {
		t.Fatalf("second AppendIDs = %v, want IDs after %d", ids2, ids1[2])
	}
	if err := sp.Remove(ctx, ids2); err != nil {
		t.Fatal(err)
	}
	if err := sp.Close(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("empty KeepOpen spool left %s behind: %v", f, err)
		}
	}

	// Refused rows must still survive Close under KeepOpen.
	sp2, err := spool.Open(ctx, path, spool.Caps{KeepOpen: true})
	if err != nil {
		t.Fatal(err)
	}
	ids3, err := sp2.AppendIDs(ctx, entries("bad", 1))
	if err != nil {
		t.Fatal(err)
	}
	if err := sp2.Refuse(ctx, []spool.Refusal{{
		Entry:  spool.Entry{ID: ids3[0], EventID: "bad-0", EndedAt: time.Now().UTC(), Data: []byte(`{"id":"bad-0"}`)},
		Reason: "400",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := sp2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("spool with refused rows removed on Close: %v", err)
	}
}

// TestSpool_RefusesOtherFormat opens a spool written in the format before
// event IDs had a column: its events would replay without one.
func TestSpool_RefusesOtherFormat(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "old.spool.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE waiting (id INTEGER PRIMARY KEY, version INTEGER, ended INTEGER, data BLOB);
		INSERT INTO waiting (version, ended, data) VALUES (1, 0, '{}')`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := spool.Open(t.Context(), path, spool.Caps{}); err == nil || !strings.Contains(err.Error(), "format") {
		t.Fatalf("Open = %v, want a format error", err)
	}
}

const childEnv = "O2ROUTER_SPOOL_KILL_CHILD"

// TestSpool_SurvivesKill kills a process that is appending batches as fast as
// it can, then reopens its spool: every batch it reported is there, and no
// batch is half written.
func TestSpool_SurvivesKill(t *testing.T) {
	if path := os.Getenv(childEnv); path != "" {
		appendForever(path)
		return
	}
	t.Parallel()
	const batch, reported = 10, 50
	path := filepath.Join(t.TempDir(), "sink.spool.db")
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSpool_SurvivesKill$")
	cmd.Env = append(os.Environ(), childEnv+"="+path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(out)
	for n := 0; n < reported && lines.Scan(); {
		if lines.Text() == "appended" {
			n++
		}
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()

	sp, err := spool.Open(t.Context(), path, spool.Caps{})
	if err != nil {
		t.Fatalf("reopen after kill: %v", err)
	}
	defer func() { _ = sp.Close() }()
	st := sp.Stats()
	if st.Waiting < reported*batch || st.Waiting%batch != 0 {
		t.Fatalf("waiting = %d, want a whole number of %d-event batches, at least %d", st.Waiting, batch, reported*batch)
	}
	var rows int64
	for after := int64(0); ; {
		got, err := sp.Next(t.Context(), after, 500)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) == 0 {
			break
		}
		for _, e := range got {
			var v struct{ ID string }
			if err := json.Unmarshal(e.Data, &v); err != nil || v.ID != e.EventID {
				t.Fatalf("row %d is torn: %q", e.ID, e.Data)
			}
		}
		rows += int64(len(got))
		after = got[len(got)-1].ID
	}
	if rows != st.Waiting {
		t.Fatalf("read %d rows, stats say %d", rows, st.Waiting)
	}
}

func appendForever(path string) {
	sp, err := spool.Open(context.Background(), path, spool.Caps{})
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	for i := 0; ; i++ {
		if err := sp.Append(context.Background(), entries(strconv.Itoa(i), 10)); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		fmt.Println("appended")
	}
}
